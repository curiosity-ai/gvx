// Port of pkg/rungvx/volume.go: `rungvx volume create|ls|inspect|compact|rm|prune`.

using System.Text;
using Gvx.Runsc;
using Gvx.Sdk;
using Gvx.Sentry.Control.Controlapi;
using Gvx.Specs;
using Gvx.Time;
using IoStream = System.IO.Stream;

namespace Gvx.Rungvx;

/// <summary>volumeFormatRow: the --format view of one volume ls row.</summary>
[GoName("rungvx.volumeFormatRow")]
internal sealed class VolumeFormatRow : GoStruct
{
    [Json("Driver")]
    public string Driver = "";

    [Json("Name")]
    public string Name = "";

    [Json("Mountpoint")]
    public string Mountpoint = "";

    [Json("CreatedAt")]
    public string CreatedAt = "";

    [Json("Size")]
    public string Size = "";

    [Json("Allocated")]
    public string Allocated = "";

    [Json("SizeBytes")]
    public long SizeBytes;

    [Json("AllocatedBytes")]
    public long AllocatedBytes;

    [Json("InUse")]
    public bool InUse;

    [Json("LockMode", omitEmpty: true)]
    public string LockMode = "";
}

/// <summary>gvx.VolumeInfo with its Go type model, for inspect output.</summary>
[GoName("gvx.VolumeInfo")]
internal sealed class VolumeInfoView : GoStruct
{
    [Json("Name")]
    public string Name = "";

    [Json("Driver")]
    [GoType("gvx.MountDriver")]
    public string Driver = "";

    [Json("Mountpoint")]
    public string Mountpoint = "";

    [Json("CreatedAt")]
    public GoTime CreatedAt;

    [Json("SizeBytes")]
    public long SizeBytes;

    [Json("AllocatedBytes")]
    public long AllocatedBytes;

    [Json("InUse")]
    public bool InUse;

    [Json("LockMode", omitEmpty: true)]
    public string LockMode = "";

    public static VolumeInfoView Of(VolumeInfo v) => new()
    {
        Name = v.Name,
        Driver = v.Driver,
        Mountpoint = v.Mountpoint,
        CreatedAt = v.CreatedAt,
        SizeBytes = v.SizeBytes,
        AllocatedBytes = v.AllocatedBytes,
        InUse = v.InUse,
        LockMode = v.LockMode,
    };
}

public static partial class Rungvx
{
    private const string VolumeDirFlagUsage = "Named volume directory (overrides -cache-dir and GVX_VOLUME_DIR)";

    private const string VolumeCacheDirUsage = "Override cache parent directory (uses DIR/volumes; otherwise GVX_VOLUME_DIR or platform data dir)";

    private static Command VolumeCommand() => new(
        "volume",
        [],
        "Manage named local volumes (create, ls, inspect, compact, rm, prune).",
        ["rungvx volume <create|ls|inspect|compact|rm|prune> [flags] [args...]"],
        VolumeGroupSubcommand);

    private static int VolumeGroupSubcommand(CancellationToken ctx, string[] args, CliIO streams)
    {
        if (args.Length == 0)
        {
            PrintVolumeGroupUsage(streams.Stderr);
            return 2;
        }
        string sub = args[0];
        string[] rest = args[1..];
        switch (sub)
        {
            case "-h" or "--help" or "help":
                PrintVolumeGroupUsage(streams.Stdout);
                return 0;
            case "create":
                return VolumeCreateSubcommand(rest, streams.Stdout, streams.Stderr);
            case "ls" or "list":
                return VolumeListSubcommand(rest, streams.Stdout, streams.Stderr);
            case "inspect":
                return VolumeInspectSubcommand(rest, streams.Stdout, streams.Stderr);
            case "compact":
                return VolumeCompactSubcommand(rest, streams.Stdout, streams.Stderr);
            case "rm" or "remove":
                return VolumeRemoveSubcommand(rest, streams.Stdout, streams.Stderr);
            case "prune":
                return VolumePruneSubcommand(rest, streams);
            default:
                Fprintf(streams.Stderr, $"rungvx volume: unknown subcommand {GoText.Quote(sub)}\n");
                PrintVolumeGroupUsage(streams.Stderr);
                return 2;
        }
    }

    private static void PrintVolumeGroupUsage(IoStream w) => Fprintf(w,
        "Usage: rungvx volume <subcommand> [flags] [args...]\n" +
        "\n" +
        "Subcommands:\n" +
        "  create      Create a named volume (ext4lite or hostfs)\n" +
        "  ls, list    List named volumes\n" +
        "  inspect     Print detailed metadata for one or more volumes\n" +
        "  compact     Replay journal, punch free blocks, and compact unlocked ext4lite volumes\n" +
        "  rm, remove  Remove one or more unlocked volumes\n" +
        "  prune       Remove all unlocked local volumes\n");

    private static (StringValue CacheDir, StringValue VolumeDir) AddVolumeStoreFlags(FlagSet fs) =>
        (fs.String("cache-dir", "", VolumeCacheDirUsage), fs.String("volume-dir", "", VolumeDirFlagUsage));

    private static Exception VolumeNotFound(string name, Exception e) =>
        GvxErrors.Is(e, GvxErrors.ErrVolumeNotFound) ? new RungvxException("no such volume: " + name, e) : e;

    private static int VolumeCreateSubcommand(string[] args, IoStream stdout, IoStream stderr)
    {
        const string cmdName = "volume create";
        FlagSet fs = NewImageFlagSet(cmdName, stderr);
        (StringValue cacheDir, StringValue volumeDir) = AddVolumeStoreFlags(fs);
        var driver = new StringValue();
        fs.StringVar(driver, "d", MountDriver.Ext4lite, "Volume driver (ext4lite or hostfs)");
        fs.StringVar(driver, "driver", MountDriver.Ext4lite, "Volume driver (ext4lite or hostfs)");
        if (ParseImageFlags(fs, args, out int code))
        {
            return code;
        }
        if (fs.NArg() > 1)
        {
            return ImageUsageError(stderr, cmdName, $"at most one VOLUME argument, got {fs.NArg()}");
        }
        string name = fs.NArg() == 1 ? fs.Arg(0) : "";
        try
        {
            VolumeInfo vi = new VolumeStore(cacheDir.Value, volumeDir.Value).Create(name, GoText.TrimSpace(driver.Value));
            Fprintln(stdout, vi.Name);
            return 0;
        }
        catch (Exception e) when (IsCliError(e))
        {
            return GvxErrors.Is(e, GvxErrors.ErrInvalidConfig) ? ImageUsageError(stderr, cmdName, e.Message) : ImageFail(stderr, cmdName, e);
        }
    }

    private static int VolumeListSubcommand(string[] args, IoStream stdout, IoStream stderr)
    {
        const string cmdName = "volume ls";
        FlagSet fs = NewImageFlagSet(cmdName, stderr);
        (StringValue cacheDir, StringValue volumeDir) = AddVolumeStoreFlags(fs);
        var quiet = new BoolValue();
        fs.BoolVar(quiet, "q", false, "Print only volume names");
        fs.BoolVar(quiet, "quiet", false, "Print only volume names");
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
        List<VolumeInfo> vols;
        try
        {
            vols = new VolumeStore(cacheDir.Value, volumeDir.Value).List() ?? [];
        }
        catch (Exception e) when (IsCliError(e))
        {
            return ImageFail(stderr, cmdName, e);
        }
        if (quiet.Value)
        {
            var sb = new StringBuilder();
            foreach (VolumeInfo v in vols)
            {
                sb.Append(v.Name).Append('\n');
            }
            Fprintf(stdout, sb.ToString());
            return 0;
        }
        var rows = new List<VolumeFormatRow>(vols.Count);
        foreach (VolumeInfo v in vols)
        {
            rows.Add(new VolumeFormatRow
            {
                Driver = v.Driver,
                Name = v.Name,
                Mountpoint = v.Mountpoint,
                CreatedAt = FormatCreatedAt(v.CreatedAt),
                Size = HumanSize(v.SizeBytes),
                Allocated = HumanSize(v.AllocatedBytes),
                SizeBytes = v.SizeBytes,
                AllocatedBytes = v.AllocatedBytes,
                InUse = v.InUse,
                LockMode = v.LockMode,
            });
        }
        string? usageErr = RenderListFormat(stdout, format.Value, rows, w =>
        {
            TabWriter tw = NewTable();
            tw.Write("DRIVER\tVOLUME NAME\tALLOCATED\tSIZE\n");
            foreach (VolumeFormatRow r in rows)
            {
                tw.Write($"{r.Driver}\t{r.Name}\t{r.Allocated}\t{r.Size}\n");
            }
            Fprintf(w, tw.Flush());
        });
        return usageErr is not null ? ImageUsageError(stderr, cmdName, usageErr) : 0;
    }

    private static int VolumeInspectSubcommand(string[] args, IoStream stdout, IoStream stderr)
    {
        const string cmdName = "volume inspect";
        FlagSet fs = NewImageFlagSet(cmdName, stderr);
        (StringValue cacheDir, StringValue volumeDir) = AddVolumeStoreFlags(fs);
        StringValue format = AddFormatFlag(fs, "Format output using json (default) or a Go template");
        if (ParseImageFlags(fs, args, out int code))
        {
            return code;
        }
        if (fs.NArg() == 0)
        {
            return ImageUsageError(stderr, cmdName, "missing VOLUME argument");
        }
        string spec = GoText.TrimSpace(format.Value);
        if (spec is not "" and not "json")
        {
            if (!CompileFormatTemplate(spec, out Template.FormatTemplate? tmpl, out _, out string? ferr))
            {
                return ImageUsageError(stderr, cmdName, $"invalid --format {GoText.Quote(format.Value)}: {ferr}");
            }
            if (tmpl is null)
            {
                return ImageUsageError(stderr, cmdName, $"invalid --format {GoText.Quote(format.Value)}: table requires a Go template expression");
            }
        }
        var store = new VolumeStore(cacheDir.Value, volumeDir.Value);
        code = 0;
        var items = new List<VolumeInfoView>();
        foreach (string name in fs.Args())
        {
            try
            {
                items.Add(VolumeInfoView.Of(store.Inspect(name)));
            }
            catch (Exception e) when (IsCliError(e))
            {
                code = ImageFail(stderr, cmdName, VolumeNotFound(name, e));
            }
        }
        if (items.Count == 0 && code != 0 && spec is not "" and not "json")
        {
            return code;
        }
        string? usageErr = RenderInspectFormat(stdout, format.Value, items);
        return usageErr is not null ? ImageUsageError(stderr, cmdName, usageErr) : code;
    }

    private static int VolumeCompactSubcommand(string[] args, IoStream stdout, IoStream stderr)
    {
        const string cmdName = "volume compact";
        FlagSet fs = NewImageFlagSet(cmdName, stderr);
        (StringValue cacheDir, StringValue volumeDir) = AddVolumeStoreFlags(fs);
        if (ParseImageFlags(fs, args, out int code))
        {
            return code;
        }
        if (fs.NArg() == 0)
        {
            return ImageUsageError(stderr, cmdName, "missing VOLUME argument");
        }
        var store = new VolumeStore(cacheDir.Value, volumeDir.Value);
        code = 0;
        foreach (string name in fs.Args())
        {
            try
            {
                Fprintln(stdout, store.Compact(name).Name);
            }
            catch (Exception e) when (IsCliError(e))
            {
                code = ImageFail(stderr, cmdName, VolumeNotFound(name, e));
            }
        }
        return code;
    }

    private static int VolumeRemoveSubcommand(string[] args, IoStream stdout, IoStream stderr)
    {
        const string cmdName = "volume rm";
        FlagSet fs = NewImageFlagSet(cmdName, stderr);
        (StringValue cacheDir, StringValue volumeDir) = AddVolumeStoreFlags(fs);
        var force = new BoolValue();
        fs.BoolVar(force, "f", false, "Ignore nonexistent volumes");
        fs.BoolVar(force, "force", false, "Ignore nonexistent volumes");
        if (ParseImageFlags(fs, args, out int code))
        {
            return code;
        }
        if (fs.NArg() == 0)
        {
            return ImageUsageError(stderr, cmdName, "missing VOLUME argument");
        }
        var store = new VolumeStore(cacheDir.Value, volumeDir.Value);
        code = 0;
        foreach (string name in fs.Args())
        {
            try
            {
                store.Remove(name);
                Fprintln(stdout, name);
            }
            catch (Exception e) when (IsCliError(e))
            {
                if (force.Value && GvxErrors.Is(e, GvxErrors.ErrVolumeNotFound))
                {
                    continue;
                }
                code = ImageFail(stderr, cmdName, VolumeNotFound(name, e));
            }
        }
        return code;
    }

    private static int VolumePruneSubcommand(string[] args, CliIO streams)
    {
        const string cmdName = "volume prune";
        FlagSet fs = NewImageFlagSet(cmdName, streams.Stderr);
        (StringValue cacheDir, StringValue volumeDir) = AddVolumeStoreFlags(fs);
        var force = new BoolValue();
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
        try
        {
            if (!ConfirmPrune(streams.Stdin, streams.Stdout, force.Value, "This will remove all local volumes not locked by a running sandbox."))
            {
                return 0;
            }
            VolumePruneReport report;
            try
            {
                report = new VolumeStore(cacheDir.Value, volumeDir.Value).Prune();
            }
            catch (VolumePruneException pe)
            {
                WriteVolumePruneReport(streams.Stdout, pe.Report);
                return ImageFail(streams.Stderr, cmdName, pe);
            }
            WriteVolumePruneReport(streams.Stdout, report);
            Fprintf(streams.Stdout, $"Total reclaimed space: {HumanSize(report.SpaceReclaimed)}\n");
            return 0;
        }
        catch (Exception e) when (IsCliError(e))
        {
            return ImageFail(streams.Stderr, cmdName, e);
        }
    }

    private static void WriteVolumePruneReport(IoStream w, VolumePruneReport report)
    {
        if (report.Deleted is not { Count: > 0 })
        {
            return;
        }
        var sb = new StringBuilder("Deleted Volumes:\n");
        foreach (string name in report.Deleted)
        {
            sb.Append(name).Append('\n');
        }
        sb.Append('\n');
        Fprintf(w, sb.ToString());
    }
}
