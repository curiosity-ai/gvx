// Port of runsc/checkpointgofer/main.go: the checkpoint gofer, which serves
// remote checkpoint files (GCS) to the sentry over stateipc.

using System.Text;
using Gvx.Errors;
using Gvx.Runsc.Checkpointgofer.Gcs;
using Gvx.Runsc.Cmd.Util;
using Gvx.Runsc.Subcommands;
using Gvx.Sentry.State.Stateipc;
using RunscUtil = Gvx.Runsc.Cmd.Util.Util;
using UnetSocket = Gvx.Unet.Socket;
using UrpcServer = Gvx.Urpc.Server;

namespace Gvx.Runsc.Checkpointgofer;

/// <summary>Options that configure the checkpoint gofer for GCS (Go: GCSOptions).</summary>
public sealed class GCSOptions
{
    /// <summary>Whether a token is set (Go: Token != nil).</summary>
    public bool HasToken { get; set; }

    /// <summary>The token's access_token.</summary>
    public string AccessToken { get; set; } = "";

    /// <summary>The token's token_type.</summary>
    public string TokenType { get; set; } = "";

    /// <summary>The bucket of the checkpoint files.</summary>
    public string Bucket { get; set; } = "";

    /// <summary>Prepended to file names, as a string, to form object names.</summary>
    public string ObjectPrefix { get; set; } = "";

    /// <summary>"safe" (or empty), "disable", or "force".</summary>
    public string ParallelCompositeUpload { get; set; } = "";

    /// <summary>
    /// Decodes the first JSON value of data as encoding/json's Decoder does,
    /// with its error texts. Throws <see cref="RunscException"/>.
    /// </summary>
    public static GCSOptions Decode(byte[] data)
    {
        ReadOnlySpan<byte> d = data;
        int pos = GoJsonSyntax.SkipSpace(d, 0);
        if (pos >= d.Length)
        {
            throw new RunscException("EOF");
        }
        if (GoJsonSyntax.Validate(d[pos..]) is { } err)
        {
            if (err == "unexpected end of JSON input")
            {
                throw new RunscException("unexpected EOF");
            }
            if (!err.Contains("after top-level value", StringComparison.Ordinal))
            {
                throw new RunscException(err);
            }
        }
        int end = GoJsonSyntax.SkipValue(d, pos);
        ReadOnlySpan<byte> v = d[pos..end];
        var o = new GCSOptions();
        string? firstErr = null;
        if (v[0] == 'n')
        {
            return o;
        }
        if (v[0] != '{')
        {
            throw new RunscException($"json: cannot unmarshal {GoJsonSyntax.KindOf(v[0])} into Go value of type main.GCSOptions");
        }
        foreach ((string key, int vs, int ve) in Members(v))
        {
            ReadOnlySpan<byte> fv = v[vs..ve];
            if (key.Equals("token", StringComparison.OrdinalIgnoreCase))
            {
                if (fv[0] == 'n')
                {
                    o.HasToken = false;
                    continue;
                }
                if (fv[0] != '{')
                {
                    firstErr ??= $"json: cannot unmarshal {GoJsonSyntax.KindOf(fv[0])} into Go struct field GCSOptions.token of type oauth2.Token";
                    continue;
                }
                o.HasToken = true;
                foreach ((string tk, int ts, int te) in Members(fv))
                {
                    ReadOnlySpan<byte> tv = fv[ts..te];
                    if (tk.Equals("access_token", StringComparison.OrdinalIgnoreCase))
                    {
                        o.AccessToken = StringField(tv, o.AccessToken, "token.access_token", ref firstErr);
                    }
                    else if (tk.Equals("token_type", StringComparison.OrdinalIgnoreCase))
                    {
                        o.TokenType = StringField(tv, o.TokenType, "token.token_type", ref firstErr);
                    }
                }
            }
            else if (key.Equals("bucket", StringComparison.OrdinalIgnoreCase))
            {
                o.Bucket = StringField(fv, o.Bucket, "bucket", ref firstErr);
            }
            else if (key.Equals("object_prefix", StringComparison.OrdinalIgnoreCase))
            {
                o.ObjectPrefix = StringField(fv, o.ObjectPrefix, "object_prefix", ref firstErr);
            }
            else if (key.Equals("parallel_composite_upload", StringComparison.OrdinalIgnoreCase))
            {
                o.ParallelCompositeUpload = StringField(fv, o.ParallelCompositeUpload, "parallel_composite_upload", ref firstErr);
            }
        }
        if (firstErr is not null)
        {
            throw new RunscException(firstErr);
        }
        return o;
    }

    private static string StringField(ReadOnlySpan<byte> v, string cur, string path, ref string? firstErr)
    {
        if (v[0] == 'n')
        {
            return cur;
        }
        if (v[0] != '"')
        {
            firstErr ??= $"json: cannot unmarshal {GoJsonSyntax.KindOf(v[0])} into Go struct field GCSOptions.{path} of type string";
            return cur;
        }
        using var doc = System.Text.Json.JsonDocument.Parse(v.ToArray());
        return doc.RootElement.GetString()!;
    }

    // The members of a valid JSON object: key, and value start and end.
    private static List<(string Key, int Start, int End)> Members(ReadOnlySpan<byte> v)
    {
        var r = new List<(string, int, int)>();
        int pos = GoJsonSyntax.SkipSpace(v, 1);
        while (v[pos] != '}')
        {
            int kend = GoJsonSyntax.SkipString(v, pos);
            using var doc = System.Text.Json.JsonDocument.Parse(v[pos..kend].ToArray());
            string key = doc.RootElement.GetString()!;
            pos = GoJsonSyntax.SkipSpace(v, kend);
            pos = GoJsonSyntax.SkipSpace(v, pos + 1); // ':'
            int vend = GoJsonSyntax.SkipValue(v, pos);
            r.Add((key, pos, vend));
            pos = GoJsonSyntax.SkipSpace(v, vend);
            if (v[pos] == ',')
            {
                pos = GoJsonSyntax.SkipSpace(v, pos + 1);
            }
        }
        return r;
    }
}

/// <summary>The checkpoint gofer command (Go: checkpointGoferCmd).</summary>
public sealed class CheckpointGoferCmd : InternalSubCommand
{
    private readonly BoolValue _allowCheckpointReads = new();
    private readonly BoolValue _allowCheckpointWrites = new();
    private readonly BoolValue _allowFSCheckpointReads = new();
    private readonly BoolValue _allowFSCheckpointWrites = new();
    private readonly IntValue _sockFD = new();
    private readonly IntValue _gcsOptsFD = new();

    /// <summary>The HTTP handler of the GCS client; tests inject a fake server.</summary>
    internal HttpMessageHandler? Handler { get; set; }

    /// <inheritdoc/>
    public override string Name() => "checkpointgofer";

    /// <inheritdoc/>
    public override string Synopsis() => "runs process for remote checkpoint file access";

    /// <inheritdoc/>
    public override string Usage() =>
        "[-allow-checkpoint-reads|-allow-checkpoint-writes|-allow-fscheckpoint-reads|-allow-fscheckpoint-writes] -sock-fd=<socket fd> -gcs-opts-fd=<options fd>\n";

    /// <inheritdoc/>
    public override void SetFlags(FlagSet f)
    {
        f.BoolVar(_allowCheckpointReads, "allow-checkpoint-reads", false, "enable reading checkpoint files");
        f.BoolVar(_allowCheckpointWrites, "allow-checkpoint-writes", false, "enable writing checkpoint files");
        f.BoolVar(_allowFSCheckpointReads, "allow-fscheckpoint-reads", false, "enable reading filesystem checkpoint files");
        f.BoolVar(_allowFSCheckpointWrites, "allow-fscheckpoint-writes", false, "enable writing filesystem checkpoint files");
        f.IntVar(_sockFD, "sock-fd", -1, "FD for a Unix domain socket that is connected to the sentry");
        f.IntVar(_gcsOptsFD, "gcs-opts-fd", -1, "FD for a file containing GCSOptions in JSON");
    }

    /// <inheritdoc/>
    public override ExitStatus Execute(FlagSet f, params object?[] args)
    {
        if ((!_allowCheckpointReads.Value && !_allowCheckpointWrites.Value && !_allowFSCheckpointReads.Value && !_allowFSCheckpointWrites.Value) ||
            _sockFD.Value < 0 || _gcsOptsFD.Value < 0)
        {
            f.Usage?.Invoke();
            return ExitStatus.ExitUsageError;
        }

        Errno serr = UnetSocket.NewSocket((int)_sockFD.Value, out UnetSocket? sock);
        if (serr != Errno.NOERRNO)
        {
            RunscUtil.Fatalf($"Failed to construct unet.Socket: {serr.Message()}");
        }

        GCSOptions gcsOpts;
        using (var gcsOptsFile = new FileStream(new Microsoft.Win32.SafeHandles.SafeFileHandle((nint)_gcsOptsFD.Value, ownsHandle: true), FileAccess.Read, 1))
        {
            byte[] data;
            try
            {
                using var ms = new MemoryStream();
                gcsOptsFile.CopyTo(ms);
                data = ms.ToArray();
                gcsOpts = GCSOptions.Decode(data);
            }
            catch (Exception e) when (e is IOException or RunscException)
            {
                RunscUtil.Fatalf($"Failed to decode options: {e.Message}");
                throw;
            }
        }
        try
        {
            RunGCS(sock!, gcsOpts);
        }
        catch (Exception e) when (e is RunscException or InvalidOperationException)
        {
            RunscUtil.Fatalf(e.Message);
        }

        RunscUtil.Infof("Server stopped, exiting");
        return ExitStatus.ExitSuccess;
    }

    /// <summary>
    /// Runs the checkpoint gofer for GCS access on sock. Returns when the
    /// client disconnects (Go: runGCS). Throws with Go's message on failure.
    /// </summary>
    internal void RunGCS(UnetSocket sock, GCSOptions opts)
    {
        UrpcServer server = Serve(opts);
        server.Handle(sock);
    }

    /// <summary>Builds the urpc server of runGCS without handling a connection.</summary>
    internal UrpcServer Serve(GCSOptions opts)
    {
        if (opts.Bucket.Length == 0)
        {
            throw new RunscException("bucket must be specified");
        }
        var gcsfsOpts = new FileServerOptions
        {
            AllowCheckpointReads = _allowCheckpointReads.Value,
            AllowCheckpointWrites = _allowCheckpointWrites.Value,
            AllowFSCheckpointReads = _allowFSCheckpointReads.Value,
            AllowFSCheckpointWrites = _allowFSCheckpointWrites.Value,
            Bucket = opts.Bucket,
            ObjectPrefix = opts.ObjectPrefix,
            Handler = Handler,
        };
        if (opts.HasToken)
        {
            gcsfsOpts.TokenSource = new StaticTokenSource(opts.AccessToken, opts.TokenType);
        }
        gcsfsOpts.ParallelCompositeUpload = opts.ParallelCompositeUpload switch
        {
            "" or "safe" => ParallelCompositeUploadMode.Safe,
            "disable" => ParallelCompositeUploadMode.Disable,
            "force" => ParallelCompositeUploadMode.Force,
            _ => throw new RunscException($"unknown parallel_composite_upload value {GoText.Quote(opts.ParallelCompositeUpload)}"),
        };
        FileServer gcsfs;
        try
        {
            gcsfs = FileServer.New(CancellationToken.None, gcsfsOpts);
        }
        catch (InvalidOperationException e)
        {
            throw new RunscException($"failed to construct GCS file server: {e.Message}", e);
        }
        AsyncFileServer afs = AsyncFileServer.New(gcsfs);
        var server = new UrpcServer();
        afs.RegisterOn(server);
        return server;
    }

    /// <summary>Sets the flags as the command line would (tests).</summary>
    internal void SetForTest(bool reads, bool writes, bool fsReads, bool fsWrites)
    {
        _allowCheckpointReads.Value = reads;
        _allowCheckpointWrites.Value = writes;
        _allowFSCheckpointReads.Value = fsReads;
        _allowFSCheckpointWrites.Value = fsWrites;
    }
}

/// <summary>The checkpoint gofer binary's command set (Go: runsc/checkpointgofer main).</summary>
public static class CheckpointGofercli
{
    /// <summary>Runs the checkpoint gofer binary with the full command line and exits.</summary>
    public static void Main(string[] osArgs) =>
        Cli.Cli.Run(Gvisorbinaries.Gvisorbinaries.CheckpointGofer, [(new CheckpointGoferCmd(), "")], [], osArgs);
}
