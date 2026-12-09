// Port of pkg/rungvx/system.go: `rungvx system info|df|prune` and `rungvx info`.

using System.Text;
using Gvx.Oci;
using Gvx.Runsc;
using Gvx.Sdk;
using Gvx.Sentry.Control.Controlapi;
using Gvx.Specs;
using Gvx.Time;
using IoStream = System.IO.Stream;

namespace Gvx.Rungvx;

/// <summary>gvx.SystemInfo with its Go type model, for --format output.</summary>
[GoName("gvx.SystemInfo")]
internal sealed class SystemInfoView : GoStruct
{
    [Json("OS")]
    public string OS = "";

    [Json("Architecture")]
    public string Architecture = "";

    [Json("GoVersion")]
    public string GoVersion = "";

    [Json("NumCPU")]
    [GoType("int")]
    public long NumCPU;

    [Json("PageSize")]
    [GoType("int")]
    public long PageSize;

    [Json("DefaultBackend")]
    public string DefaultBackend = "";

    [Json("AvailableBackends")]
    public List<string>? AvailableBackends;

    [Json("BackendWarnings", omitEmpty: true)]
    public List<string>? BackendWarnings;

    [Json("HostLockdown")]
    public string HostLockdown = "";

    [Json("LayerCacheDir")]
    public string LayerCacheDir = "";

    [Json("VolumeDir")]
    public string VolumeDir = "";

    [Json("Images")]
    [GoType("int")]
    public long Images;

    [Json("Volumes")]
    [GoType("int")]
    public long Volumes;

    [Json("BackendDetails", omitEmpty: true)]
    public Dictionary<string, string>? BackendDetails;

    public static SystemInfoView Of(SystemInfo i) => new()
    {
        OS = i.OS,
        Architecture = i.Architecture,
        GoVersion = i.GoVersion,
        NumCPU = i.NumCPU,
        PageSize = i.PageSize,
        DefaultBackend = i.DefaultBackend,
        AvailableBackends = i.AvailableBackends,
        BackendWarnings = i.BackendWarnings,
        HostLockdown = i.HostLockdown,
        LayerCacheDir = i.LayerCacheDir,
        VolumeDir = i.VolumeDir,
        Images = i.Images,
        Volumes = i.Volumes,
        BackendDetails = i.BackendDetails,
    };
}

/// <summary>systemDFRow.</summary>
[GoName("rungvx.systemDFRow")]
internal sealed class SystemDFRow : GoStruct
{
    [Json("Type")]
    public string Type = "";

    [Json("TotalCount")]
    [GoType("int")]
    public long TotalCount;

    [Json("Active")]
    [GoType("int")]
    public long Active;

    [Json("Size")]
    public string Size = "";

    [Json("Reclaimable")]
    public string Reclaimable = "";
}

public static partial class Rungvx
{
    private const string SystemCacheDirUsage = "EROFS layer cache directory (also sets named volumes to DIR/volumes unless -volume-dir is set)";

    private static IEnumerable<Command> SystemCommands()
    {
        yield return new Command("system", [], "Inspect host backends, disk usage, and prune unused storage (info, df, prune).",
            ["rungvx system <info|df|prune> [flags]"], SystemGroupSubcommand);
        yield return new Command("info", [], "Display host system, execution backend, and cache directory information.",
            ["rungvx info [-f|--format json|TEMPLATE] [-cache-dir DIR] [-volume-dir DIR]"],
            (_, args, s) => SystemInfoSubcommand("info", args, s.Stdout, s.Stderr));
    }

    private static int SystemGroupSubcommand(CancellationToken ctx, string[] args, CliIO streams)
    {
        if (args.Length == 0)
        {
            PrintSystemGroupUsage(streams.Stderr);
            return 2;
        }
        string sub = args[0];
        string[] rest = args[1..];
        switch (sub)
        {
            case "-h" or "--help" or "help":
                PrintSystemGroupUsage(streams.Stdout);
                return 0;
            case "info":
                return SystemInfoSubcommand("system info", rest, streams.Stdout, streams.Stderr);
            case "df":
                return SystemDFSubcommand(rest, streams.Stdout, streams.Stderr);
            case "prune":
                return SystemPruneSubcommand(rest, streams);
            default:
                Fprintf(streams.Stderr, $"rungvx system: unknown subcommand {GoText.Quote(sub)}\n");
                PrintSystemGroupUsage(streams.Stderr);
                return 2;
        }
    }

    private static void PrintSystemGroupUsage(IoStream w) => Fprintf(w,
        "Usage: rungvx system <subcommand> [flags]\n" +
        "\n" +
        "Subcommands:\n" +
        "  info        Display host environment, available backends, and storage paths\n" +
        "  df          Show image and local volume disk usage\n" +
        "  prune       Remove unused images and optional local volumes\n");

    private static int SystemInfoSubcommand(string cmdName, string[] args, IoStream stdout, IoStream stderr)
    {
        FlagSet fs = NewImageFlagSet(cmdName, stderr);
        StringValue cacheDir = fs.String("cache-dir", "", SystemCacheDirUsage);
        StringValue volumeDir = fs.String("volume-dir", "", VolumeDirFlagUsage);
        TuneFlags tune = AddTuneFlags(fs);
        StringValue format = AddFormatFlag(fs, "Format output using table (default), json, or a Go template");
        if (ParseImageFlags(fs, args, out int code))
        {
            return code;
        }
        if (fs.NArg() != 0)
        {
            return ImageUsageError(stderr, cmdName, $"unexpected argument {GoText.Quote(fs.Arg(0))}");
        }
        string spec = GoText.TrimSpace(format.Value);
        if (spec is not "" and not "table" and not "json" && !CompileFormatTemplate(spec, out _, out _, out string? ferr))
        {
            return ImageUsageError(stderr, cmdName, $"invalid --format {GoText.Quote(format.Value)}: {ferr}");
        }
        Gvx.Tuning.Values tuned;
        try
        {
            tuned = tune.Values();
        }
        catch (RungvxException e)
        {
            return ImageUsageError(stderr, cmdName, e.Message);
        }
        SystemInfoView info;
        try
        {
            info = SystemInfoView.Of(GvxSdk.ProbeSystemInfoWithOptions(new SystemInfoOptions(cacheDir.Value, volumeDir.Value, tuned)));
        }
        catch (Exception e) when (IsCliError(e))
        {
            return ImageFail(stderr, cmdName, e);
        }
        string? usageErr = RenderSingleFormat(stdout, format.Value, info, w =>
        {
            var tw = new TabWriter(18, 2, (byte)' ');
            string backends = info.AvailableBackends is { Count: > 0 } ? string.Join(", ", info.AvailableBackends) : "none";
            tw.Write($"OS/Arch:\t{info.OS}/{info.Architecture}\n");
            tw.Write($"Go Version:\t{info.GoVersion}\n");
            tw.Write($"CPUs:\t{info.NumCPU}\n");
            tw.Write($"Page Size:\t{info.PageSize} B\n");
            tw.Write($"Default Backend:\t{info.DefaultBackend}\n");
            tw.Write($"Available Backends:\t{backends}\n");
            tw.Write($"Host Lockdown:\t{info.HostLockdown}\n");
            tw.Write($"Layer Cache Dir:\t{info.LayerCacheDir}\n");
            tw.Write($"Volume Dir:\t{info.VolumeDir}\n");
            tw.Write($"Images:\t{info.Images}\n");
            tw.Write($"Volumes:\t{info.Volumes}\n");
            var sb = new StringBuilder(tw.Flush());
            foreach (string warn in info.BackendWarnings ?? [])
            {
                sb.Append("WARNING: ").Append(warn).Append('\n');
            }
            Fprintf(w, sb.ToString());
        });
        return usageErr is not null ? ImageUsageError(stderr, cmdName, usageErr) : 0;
    }

    internal static string FormatReclaimable(long reclaimable, long total) =>
        reclaimable <= 0 || total <= 0 ? "0B" : $"{HumanSize(reclaimable)} ({reclaimable * 100 / total}%)";

    private static int SystemDFSubcommand(string[] args, IoStream stdout, IoStream stderr)
    {
        const string cmdName = "system df";
        FlagSet fs = NewImageFlagSet(cmdName, stderr);
        StringValue cacheDir = fs.String("cache-dir", "", SystemCacheDirUsage);
        StringValue volumeDir = fs.String("volume-dir", "", VolumeDirFlagUsage);
        TuneFlags tune = AddTuneFlags(fs);
        var verbose = new BoolValue();
        fs.BoolVar(verbose, "v", false, "Show detailed per-image and per-volume space usage");
        fs.BoolVar(verbose, "verbose", false, "Show detailed per-image and per-volume space usage");
        StringValue format = fs.String("format", "", "Output format: table (default), json, or a Go template");
        if (ParseImageFlags(fs, args, out int code))
        {
            return code;
        }
        if (fs.NArg() != 0)
        {
            return ImageUsageError(stderr, cmdName, $"unexpected argument {GoText.Quote(fs.Arg(0))}");
        }
        string spec = GoText.TrimSpace(format.Value);
        if (spec is not "" and not "table" and not "json" && !CompileFormatTemplate(spec, out _, out _, out string? ferr))
        {
            return ImageUsageError(stderr, cmdName, $"invalid --format {GoText.Quote(format.Value)}: {ferr}");
        }
        Gvx.Tuning.Values tuned;
        try
        {
            tuned = tune.Values();
        }
        catch (RungvxException e)
        {
            return ImageUsageError(stderr, cmdName, e.Message);
        }
        try
        {
            string resolvedDir = GoText.TrimSpace(cacheDir.Value);
            if (resolvedDir.Length == 0)
            {
                resolvedDir = LayerCache.DefaultCacheDir();
            }
            CacheDiskUsage imgDU = default;
            LayerCache? cache = null;
            if (Directory.Exists(resolvedDir))
            {
                cache = GvxSdk.NewLayerCacheWithTuning(resolvedDir, tuned);
                imgDU = cache.DiskUsage();
            }
            var volStore = new VolumeStore(cacheDir.Value, volumeDir.Value);
            VolumeDiskUsage volDU = volStore.DiskUsage();
            List<SystemDFRow> rows =
            [
                new SystemDFRow
                {
                    Type = "Images",
                    TotalCount = imgDU.TotalImages,
                    Active = imgDU.ActiveImages,
                    Size = HumanSize(imgDU.TotalBytes),
                    Reclaimable = FormatReclaimable(imgDU.ReclaimableBytes, imgDU.TotalBytes),
                },
                new SystemDFRow
                {
                    Type = "Local Volumes",
                    TotalCount = volDU.Total,
                    Active = volDU.Active,
                    Size = HumanSize(volDU.TotalBytes),
                    Reclaimable = FormatReclaimable(volDU.ReclaimableBytes, volDU.TotalBytes),
                },
            ];
            string? usageErr = RenderListFormat(stdout, format.Value, rows, w =>
            {
                TabWriter tw = NewTable();
                tw.Write("TYPE\tTOTAL\tACTIVE\tSIZE\tRECLAIMABLE\n");
                foreach (SystemDFRow r in rows)
                {
                    tw.Write($"{r.Type}\t{r.TotalCount}\t{r.Active}\t{r.Size}\t{r.Reclaimable}\n");
                }
                Fprintf(w, tw.Flush());
                if (verbose.Value)
                {
                    WriteVerboseSystemDF(w, cache, volStore);
                }
            });
            return usageErr is not null ? ImageUsageError(stderr, cmdName, usageErr) : 0;
        }
        catch (Exception e) when (IsCliError(e))
        {
            return ImageFail(stderr, cmdName, e);
        }
    }

    private static void WriteVerboseSystemDF(IoStream w, LayerCache? cache, VolumeStore volStore)
    {
        GoTime now = Now();
        var sb = new StringBuilder("\nImages space usage:\n");
        TabWriter itw = NewTable();
        itw.Write("REPOSITORY\tTAG\tARCH\tIMAGE ID\tCREATED\tSIZE\n");
        if (cache is not null)
        {
            foreach (string arch in (string[])["amd64", "arm64"])
            {
                foreach (ImageRow r in ImageRows(cache.ListImages(arch), true, null))
                {
                    itw.Write($"{r.Repository}\t{r.Tag}\t{arch}\t{ShortImageID(r.ID)}\t{CreatedSince(r.Created, now)}\t{HumanSize(r.Size)}\n");
                }
            }
        }
        sb.Append(itw.Flush());
        List<VolumeInfo> vols = volStore.List() ?? [];
        sb.Append("\nLocal Volumes space usage:\n");
        TabWriter vtw = NewTable();
        vtw.Write("VOLUME NAME\tDRIVER\tIN USE\tALLOCATED\tSIZE\n");
        foreach (VolumeInfo v in vols)
        {
            vtw.Write($"{v.Name}\t{v.Driver}\t{GoBool(v.InUse)}\t{HumanSize(v.AllocatedBytes)}\t{HumanSize(v.SizeBytes)}\n");
        }
        sb.Append(vtw.Flush());
        Fprintf(w, sb.ToString());
    }

    private static int SystemPruneSubcommand(string[] args, CliIO streams)
    {
        const string cmdName = "system prune";
        FlagSet fs = NewImageFlagSet(cmdName, streams.Stderr);
        ImageCacheFlags cacheFlags = AddImageCacheFlags(fs);
        StringValue volumeDir = fs.String("volume-dir", "", VolumeDirFlagUsage);
        StringValue platformFlag = fs.String("platform", "", "Target image platform (linux/amd64 or linux/arm64)");
        var all = new BoolValue();
        var force = new BoolValue();
        fs.BoolVar(all, "a", false, "Remove all cached images, not only dangling images");
        fs.BoolVar(all, "all", false, "Remove all cached images, not only dangling images");
        BoolValue pruneVolumes = fs.Bool("volumes", false, "Prune unlocked local volumes");
        fs.BoolVar(force, "f", false, "Do not prompt for confirmation");
        fs.BoolVar(force, "force", false, "Do not prompt for confirmation");
        if (ParseImageFlags(fs, args, out int code))
        {
            return code;
        }
        if (fs.NArg() != 0)
        {
            return ImageUsageError(streams.Stderr, cmdName, $"unexpected argument {GoText.Quote(fs.Arg(0))}");
        }
        bool archExplicit;
        try
        {
            archExplicit = ApplyPlatformFlag(fs, platformFlag.Value, cacheFlags.Arch);
        }
        catch (RungvxException e)
        {
            return ImageUsageError(streams.Stderr, cmdName, e.Message);
        }
        var targets = new List<string> { "dangling images" };
        if (all.Value)
        {
            targets = [archExplicit ? "all cached images for the selected architecture" : "all cached images"];
        }
        if (pruneVolumes.Value)
        {
            targets.Add("all unlocked local volumes");
        }
        string warning = "This will remove " + string.Join(" and ", targets) + ".";
        try
        {
            if (!ConfirmPrune(streams.Stdin, streams.Stdout, force.Value, warning))
            {
                return 0;
            }
        }
        catch (Exception e) when (IsCliError(e))
        {
            return ImageFail(streams.Stderr, cmdName, e);
        }
        long totalReclaimed = 0;
        code = 0;
        string resolvedDir = GoText.TrimSpace(cacheFlags.CacheDir.Value);
        if (resolvedDir.Length == 0)
        {
            try
            {
                resolvedDir = LayerCache.DefaultCacheDir();
            }
            catch (Exception e) when (IsCliError(e))
            {
                return ImageFail(streams.Stderr, cmdName, e);
            }
        }
        if (Directory.Exists(resolvedDir))
        {
            LayerCache? cache = null;
            string arch = "";
            try
            {
                (cache, arch) = cacheFlags.Open();
            }
            catch (Exception e) when (IsCliError(e))
            {
                code = ImageFail(streams.Stderr, cmdName, e);
            }
            if (cache is not null)
            {
                string[] arches = archExplicit ? [arch] : ["amd64", "arm64"];
                var combined = new PruneReport();
                foreach (string a in arches)
                {
                    PruneReport imgReport;
                    Exception? pruneErr = null;
                    try
                    {
                        imgReport = cache.PruneImages(new PruneOptions(a, all.Value));
                    }
                    catch (PruneException pe)
                    {
                        imgReport = pe.Report;
                        pruneErr = pe;
                    }
                    foreach (string u in imgReport.Untagged)
                    {
                        if (!combined.Untagged.Contains(u))
                        {
                            combined.Untagged.Add(u);
                        }
                    }
                    foreach (string d in imgReport.Deleted)
                    {
                        if (!combined.Deleted.Contains(d))
                        {
                            combined.Deleted.Add(d);
                        }
                    }
                    combined.SpaceReclaimed += imgReport.SpaceReclaimed;
                    if (pruneErr is not null)
                    {
                        code = ImageFail(streams.Stderr, cmdName, pruneErr);
                    }
                }
                WriteImagePruneReport(streams.Stdout, combined);
                totalReclaimed += combined.SpaceReclaimed;
            }
        }
        if (pruneVolumes.Value)
        {
            var volStore = new VolumeStore(cacheFlags.CacheDir.Value, volumeDir.Value);
            VolumePruneReport volReport;
            Exception? volErr = null;
            try
            {
                volReport = volStore.Prune();
            }
            catch (VolumePruneException pe)
            {
                volReport = pe.Report;
                volErr = pe;
            }
            catch (Exception e) when (IsCliError(e))
            {
                volReport = new VolumePruneReport();
                volErr = e;
            }
            WriteVolumePruneReport(streams.Stdout, volReport);
            totalReclaimed += volReport.SpaceReclaimed;
            if (volErr is not null)
            {
                code = ImageFail(streams.Stderr, cmdName, volErr);
            }
        }
        Fprintf(streams.Stdout, $"Total reclaimed space: {HumanSize(totalReclaimed)}\n");
        return code;
    }
}
