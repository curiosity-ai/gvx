// Port of pkg/rungvx/imagecmd.go and tune.go: the shared flags and helpers of
// the image commands, and `rungvx tune list`.

using System.Net;
using Gvx.Oci;
using Gvx.Runsc;
using Gvx.Sdk;
using Gvx.Sentry.Control.Controlapi;
using TuningValues = Gvx.Tuning.Values;

namespace Gvx.Rungvx;

/// <summary>listFlag: a repeatable flag that keeps every value.</summary>
internal sealed class ListFlag : Gvx.Runsc.Flag.IValue, Gvx.Runsc.Flag.IZeroString
{
    public List<string> Items { get; } = [];

    public string String() => string.Join(" ", Items);

    public Exception? Set(string s)
    {
        Items.Add(s);
        return null;
    }

    public string ZeroString() => "";
}

/// <summary>multiStringFlag: a repeatable flag that splits values at commas.</summary>
internal sealed class MultiStringFlag : Gvx.Runsc.Flag.IValue, Gvx.Runsc.Flag.IZeroString
{
    public List<string> Items { get; } = [];

    public string String() => string.Join(",", Items);

    public Exception? Set(string s)
    {
        foreach (string part in s.Split(','))
        {
            string trimmed = GoText.TrimSpace(part);
            if (trimmed.Length != 0)
            {
                Items.Add(trimmed);
            }
        }
        return null;
    }

    public string ZeroString() => "";
}

/// <summary>tuneFlags.</summary>
internal sealed class TuneFlags
{
    public ListFlag Pairs { get; init; } = new();

    public StringValue File { get; init; } = null!;

    /// <summary>values: the tuning values of --tune-file and --tune. Throws with Go's text.</summary>
    public TuningValues Values()
    {
        var v = default(TuningValues);
        string path = GoText.TrimSpace(File.Value);
        if (path.Length != 0)
        {
            byte[] data;
            try
            {
                data = Rungvx.ReadHostFile(path);
            }
            catch (Exception e) when (e is IOException or RungvxException)
            {
                throw new RungvxException("--tune-file: " + e.Message, e);
            }
            v = Gvx.Tuning.Tuning.ParseJSON(data, out Gvx.Tuning.TuningException? err);
            if (err is not null)
            {
                throw new RungvxException($"--tune-file {path}: {err.Message}", err);
            }
        }
        foreach (string pair in Pairs.Items)
        {
            int eq = pair.IndexOf('=');
            if (eq < 0)
            {
                throw new RungvxException($"--tune {GoText.Quote(pair)}: want KEY=VALUE");
            }
            try
            {
                v = v.Set(GoText.TrimSpace(pair[..eq]), pair[(eq + 1)..]);
            }
            catch (Gvx.Tuning.TuningException e)
            {
                throw new RungvxException("--tune: " + e.Message, e);
            }
        }
        return v;
    }
}

/// <summary>imageCacheFlags.</summary>
internal sealed class ImageCacheFlags
{
    public StringValue CacheDir { get; init; } = null!;

    public StringValue Arch { get; init; } = null!;

    public TuneFlags Tune { get; init; } = null!;

    public (LayerCache Cache, string Arch) OpenPullCache(List<string> hostDNS)
    {
        IPEndPoint[] servers = Rungvx.ParseHostDNS(hostDNS);
        (LayerCache cache, string arch) = Open();
        cache.SetDNSServers(servers);
        return (cache, arch);
    }

    public (LayerCache Cache, string Arch) Open()
    {
        TuningValues tuned = Tune.Values();
        LayerCache cache = GvxSdk.NewLayerCacheWithTuning(GoText.TrimSpace(CacheDir.Value), tuned);
        return (cache, GoText.TrimSpace(Arch.Value));
    }

    public string ResolveCacheDir()
    {
        string dir = GoText.TrimSpace(CacheDir.Value);
        return dir.Length != 0 ? dir : LayerCache.DefaultCacheDir();
    }

    public (LayerCache? Cache, string Arch, bool Exists) OpenExisting()
    {
        TuningValues tuned = Tune.Values();
        string dir = ResolveCacheDir();
        if (!Rungvx.PathExists(dir))
        {
            return (null, GoText.TrimSpace(Arch.Value), false);
        }
        LayerCache cache = GvxSdk.NewLayerCacheWithTuning(dir, tuned);
        return (cache, GoText.TrimSpace(Arch.Value), true);
    }

    public (LayerCache? Cache, string Arch, bool Exists) OpenExistingPullCache(List<string> hostDNS)
    {
        IPEndPoint[] servers = Rungvx.ParseHostDNS(hostDNS);
        (LayerCache? cache, string arch, bool ok) = OpenExisting();
        if (!ok)
        {
            return (null, arch, false);
        }
        cache!.SetDNSServers(servers);
        return (cache, arch, true);
    }
}

public static partial class Rungvx
{
    private const string HostDNSUsage = "DNS server of the host as IP or IP:PORT, repeatable; it replaces the discovery of the host resolver (for an Android app)";

    private const string KeepBlobsUsage = "Keep original image layer blobs in the cache so save works offline and push needs no source registry (env: GVX_KEEP_BLOBS)";

    internal static ImageCacheFlags AddImageCacheFlags(FlagSet fs) => new()
    {
        CacheDir = fs.String("cache-dir", "", "EROFS layer cache directory"),
        Arch = fs.String("arch", HostGoarch(), "Target Linux architecture (amd64 or arm64)"),
        Tune = AddTuneFlags(fs),
    };

    internal static MultiStringFlag AddHostDNSFlag(FlagSet fs)
    {
        var servers = new MultiStringFlag();
        fs.Var(servers, "host-dns", HostDNSUsage);
        return servers;
    }

    internal static bool DefaultKeepBlobs() =>
        GoText.TrimSpace(Environment.GetEnvironmentVariable("GVX_KEEP_BLOBS") ?? "").ToLowerInvariant() is "1" or "true" or "yes" or "on";

    internal static BoolValue AddKeepBlobsFlag(FlagSet fs) => fs.Bool("keep-blobs", DefaultKeepBlobs(), KeepBlobsUsage);

    /// <summary>gvx.ParseHostDNSServers with the --host-dns prefix on errors.</summary>
    internal static IPEndPoint[] ParseHostDNS(List<string> hostDNS)
    {
        string[] parsed;
        try
        {
            parsed = GvxSdk.ParseHostDNSServers(hostDNS);
        }
        catch (Exception e) when (e is GvxException or ArgumentException or FormatException)
        {
            throw new RungvxException("--host-dns: " + e.Message, e);
        }
        return [.. parsed.Select(IPEndPoint.Parse)];
    }

    internal static FlagSet NewImageFlagSet(string name, Stream stderr)
    {
        var fs = new FlagSet("rungvx " + name, ErrorHandling.ContinueOnError);
        fs.SetOutput(TextOut(stderr));
        return fs;
    }

    /// <summary>parseImageFlags: returns true to stop with code.</summary>
    internal static bool ParseImageFlags(FlagSet fs, string[] args, out int code)
    {
        code = 0;
        Exception? err = fs.Parse(NormalizeCommandArgs(fs, args));
        if (err is null)
        {
            return false;
        }
        code = ReferenceEquals(err, Gvx.Runsc.Flag.ErrHelp) ? 0 : 2;
        return true;
    }

    /// <summary>applyPlatformFlag. Throws with Go's text.</summary>
    internal static bool ApplyPlatformFlag(FlagSet fs, string platformVal, StringValue archFlag)
    {
        bool archExplicit = FlagVisited(fs, "arch");
        string p = GoText.TrimSpace(platformVal);
        if (p.Length == 0)
        {
            return archExplicit;
        }
        string platArch;
        try
        {
            platArch = ParseImagePlatformArch(p);
        }
        catch (RungvxException e)
        {
            throw new RungvxException("--platform: " + e.Message, e);
        }
        string curArch = GoText.TrimSpace(archFlag.Value).ToLowerInvariant();
        if (archExplicit && curArch.Length != 0 && curArch != platArch)
        {
            throw new RungvxException($"-arch={curArch} conflicts with --platform={p}");
        }
        archFlag.Value = platArch;
        return true;
    }

    internal static int ImageFail(Stream stderr, string command, Exception err)
    {
        Fprintf(stderr, $"rungvx {command}: {ErrText(err)}\n");
        return 1;
    }

    internal static int ImageFail(Stream stderr, string command, string err)
    {
        Fprintf(stderr, $"rungvx {command}: {err}\n");
        return 1;
    }

    internal static int ImageUsageError(Stream stderr, string command, string msg)
    {
        Fprintf(stderr, $"rungvx {command}: {msg}\n");
        return 2;
    }

    internal static string ShortImageID(string id)
    {
        string hexID = id.StartsWith("sha256:", StringComparison.Ordinal) ? id["sha256:".Length..] : id;
        return hexID.Length > 12 ? hexID[..12] : hexID;
    }

    // ------------------------------------------------------------- tune.go

    private static Command TuneCommand() => new(
        "tune",
        [],
        "List the host-side tunables that --tune and --tune-file accept.",
        ["rungvx tune list"],
        (_, args, streams) => TuneSubcommand(args, streams.Stdout, streams.Stderr));

    internal static TuneFlags AddTuneFlags(FlagSet fs)
    {
        var pairs = new ListFlag();
        fs.Var(pairs, "tune", "Set a host-side tunable: KEY=VALUE, repeatable; run `rungvx tune list` for the keys");
        StringValue file = fs.String("tune-file", "", "Read host-side tunables from a JSON object of key and value pairs; --tune wins over the file");
        return new TuneFlags { Pairs = pairs, File = file };
    }

    private static int TuneSubcommand(string[] args, Stream stdout, Stream stderr)
    {
        if (args.Length != 1 || args[0] != "list")
        {
            Fprintln(stderr, "usage: rungvx tune list");
            return 2;
        }
        WriteTunables(stdout);
        return 0;
    }

    internal static void WriteTunables(Stream w)
    {
        // tabwriter.NewWriter(w, 0, 8, 2, ' ', 0)
        var tw = new TabWriter(0, 2, (byte)' ');
        tw.Write("KEY\tTYPE\tDEFAULT\tRANGE\tUNIT\tDESCRIPTION\n");
        foreach (Gvx.Tuning.Entry e in Gvx.Tuning.Tuning.Entries())
        {
            tw.Write($"{e.Name}\t{Gvx.Tuning.KindExtensions.String(e.Kind)}\t{e.DefaultText()}\t{e.RangeText()}\t{e.Unit}\t{e.Doc}\n");
        }
        Fprintf(w, tw.Flush());
    }
}
