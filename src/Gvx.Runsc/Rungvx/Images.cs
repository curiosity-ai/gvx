// Port of pkg/rungvx/images.go, image_group.go, inspect.go, tag.go, rmi.go,
// pull.go, and login.go: the image commands over the layer cache.

using System.Globalization;
using Gvx.Oci;
using Gvx.Runsc;
using Gvx.Sdk;
using Gvx.Sentry.Control.Controlapi;
using Gvx.Specs;
using Gvx.Time;
using OciImage = Gvx.Oci.Image;
using OciReference = Gvx.Oci.Reference;

namespace Gvx.Rungvx;

/// <summary>imageFormatRow: the --format view of one images row.</summary>
[GoName("rungvx.imageFormatRow")]
internal sealed class ImageFormatRow : GoStruct
{
    [Json("CreatedAt")]
    public string CreatedAt = "";

    [Json("CreatedSince")]
    public string CreatedSince = "";

    [Json("Digest")]
    public string Digest = "";

    [Json("ID")]
    public string ID = "";

    [Json("Repository")]
    public string Repository = "";

    [Json("Size")]
    public string Size = "";

    [Json("Tag")]
    public string Tag = "";
}

/// <summary>struct{} as a map element.</summary>
[GoName("struct {}")]
internal sealed class EmptyStruct : GoStruct;

[GoName("rungvx.inspectConfig")]
internal sealed class InspectConfig : GoStruct
{
    [Json("Env")]
    public List<string>? Env;

    [Json("Cmd")]
    public List<string>? Cmd;

    [Json("Entrypoint")]
    public List<string>? Entrypoint;

    [Json("WorkingDir")]
    public string WorkingDir = "";

    [Json("User")]
    public string User = "";

    [Json("ExposedPorts", omitEmpty: true)]
    public Dictionary<string, EmptyStruct>? ExposedPorts;

    [Json("Volumes", omitEmpty: true)]
    public Dictionary<string, EmptyStruct>? Volumes;
}

[GoName("rungvx.inspectRootFS")]
internal sealed class InspectRootFS : GoStruct
{
    [Json("Type")]
    public string Type = "";

    [Json("Layers")]
    public List<string>? Layers;
}

[GoName("rungvx.inspectOutput")]
internal sealed class InspectOutput : GoStruct
{
    [Json("Id")]
    public string ID = "";

    [Json("RepoTags")]
    public List<string>? RepoTags;

    [Json("RepoDigests")]
    public List<string>? RepoDigests;

    [Json("Created")]
    public GoTime Created;

    [Json("Architecture")]
    public string Architecture = "";

    [Json("Os")]
    public string Os = "";

    [Json("Config")]
    public InspectConfig Config = new();

    [Json("RootFS")]
    public InspectRootFS RootFS = new();

    [Json("Size")]
    public long Size;
}

public static partial class Rungvx
{
    private const string NoneLabel = "<none>";

    private sealed record ImageRow(string Repository, string Tag, string Digest, string ID, GoTime Created, long Size);

    private sealed record ImageFilter(string Name, string Tag);

    private static Command ImagesCommand() => new(
        "images",
        [],
        "List the images in the layer cache.\nColumns are REPOSITORY, TAG, IMAGE ID, CREATED, and SIZE.",
        ["rungvx images [-a] [-q] [--no-trunc] [--digests] [--format table|json|TEMPLATE] [-cache-dir DIR] [-arch ARCH] [NAME[:TAG]]"],
        (ctx, args, streams) => RunImagesCommand(ctx, "images", args, streams.Stdout, streams.Stderr));

    private static ImageFilter ParseImageFilter(string arg)
    {
        OciReference r = OciReference.Parse(arg);
        string tag = "";
        int at = arg.IndexOf('@');
        string nameAndTag = at < 0 ? arg : arg[..at];
        string last = nameAndTag[(nameAndTag.LastIndexOf('/') + 1)..];
        if (last.Contains(':'))
        {
            tag = r.Tag;
        }
        return new ImageFilter(r.FamiliarName(), tag);
    }

    private static List<ImageRow> ImageRows(List<OciImage> images, bool all, ImageFilter? filter)
    {
        var rows = new List<ImageRow>();
        foreach (OciImage img in images)
        {
            string digest = img.FromArchive ? NoneLabel : img.Digest;
            string repo = img.Name;
            List<string> tags = img.Tags;
            if (tags.Count > 0)
            {
            }
            else if (img.Referenced && img.Named)
            {
                tags = [NoneLabel];
            }
            else if (all)
            {
                repo = NoneLabel;
                tags = [NoneLabel];
            }
            else
            {
                continue;
            }
            foreach (string tag in tags)
            {
                var r = new ImageRow(repo, tag, digest, img.ID, img.Created, img.Size);
                if (filter is not null && (r.Repository != filter.Name || (filter.Tag.Length != 0 && r.Tag != filter.Tag)))
                {
                    continue;
                }
                rows.Add(r);
            }
        }
        return rows;
    }

    private static int RunImagesCommand(CancellationToken ctx, string cmdName, string[] args, Stream stdout, Stream stderr)
    {
        FlagSet fs = NewImageFlagSet(cmdName, stderr);
        ImageCacheFlags cacheFlags = AddImageCacheFlags(fs);
        var all = new BoolValue();
        var quiet = new BoolValue();
        var noTrunc = new BoolValue();
        var digests = new BoolValue();
        fs.BoolVar(all, "a", false, "Show dangling images, which no tag or digest names");
        fs.BoolVar(all, "all", false, "Show dangling images, which no tag or digest names");
        fs.BoolVar(quiet, "q", false, "Print only image IDs");
        fs.BoolVar(quiet, "quiet", false, "Print only image IDs");
        fs.BoolVar(noTrunc, "no-trunc", false, "Print full image IDs");
        fs.BoolVar(digests, "digests", false, "Show manifest digests");
        StringValue format = fs.String("format", "", "Output format: table (default), json, or a Go template");
        if (ParseImageFlags(fs, args, out int code))
        {
            return code;
        }
        if (fs.NArg() > 1)
        {
            return ImageUsageError(stderr, cmdName, $"at most one NAME argument, got {fs.NArg()}");
        }
        string spec = GoText.TrimSpace(format.Value);
        if (spec is not "" and not "table" and not "json" && !CompileFormatTemplate(spec, out _, out _, out string? ferr))
        {
            return ImageUsageError(stderr, cmdName, $"invalid --format {GoText.Quote(format.Value)}: {ferr}");
        }
        ImageFilter? filter = null;
        if (fs.NArg() == 1)
        {
            try
            {
                filter = ParseImageFilter(fs.Arg(0));
            }
            catch (OciException e)
            {
                return ImageUsageError(stderr, cmdName, e.Message);
            }
        }
        List<OciImage> images = [];
        try
        {
            (LayerCache? cache, string arch, bool exists) = cacheFlags.OpenExisting();
            if (exists)
            {
                images = cache!.ListImages(arch);
            }
        }
        catch (Exception e) when (IsCliError(e))
        {
            return ImageFail(stderr, cmdName, e);
        }
        List<ImageRow> rows = ImageRows(images, all.Value, filter);
        string DisplayID(string id) => noTrunc.Value ? id : ShortImageID(id);
        if (quiet.Value)
        {
            foreach (ImageRow r in rows)
            {
                Fprintln(stdout, DisplayID(r.ID));
            }
            return 0;
        }
        GoTime now = Now();
        var items = new List<ImageFormatRow>(rows.Count);
        foreach (ImageRow r in rows)
        {
            items.Add(new ImageFormatRow
            {
                ID = DisplayID(r.ID),
                Repository = r.Repository,
                Tag = r.Tag,
                Digest = r.Digest,
                CreatedAt = FormatCreatedAt(r.Created),
                CreatedSince = CreatedSince(r.Created, now),
                Size = HumanSize(r.Size),
            });
        }
        string? usageErr = RenderListFormat(stdout, format.Value, items, w =>
        {
            TabWriter tw = NewTable();
            string header = "REPOSITORY\tTAG\t";
            if (digests.Value)
            {
                header += "DIGEST\t";
            }
            tw.Write(header + "IMAGE ID\tCREATED\tSIZE\n");
            foreach (ImageRow r in rows)
            {
                string line = r.Repository + "\t" + r.Tag + "\t";
                if (digests.Value)
                {
                    line += r.Digest + "\t";
                }
                tw.Write(line + DisplayID(r.ID) + "\t" + CreatedSince(r.Created, now) + "\t" + HumanSize(r.Size) + "\n");
            }
            Fprintf(w, tw.Flush());
        });
        if (usageErr is not null)
        {
            return ImageUsageError(stderr, cmdName, usageErr);
        }
        return 0;
    }

    /// <summary>time.Now, or GVX_RUNGVX_NOW (RFC 3339) for deterministic tests.</summary>
    internal static GoTime Now()
    {
        string? pinned = Environment.GetEnvironmentVariable("GVX_RUNGVX_NOW");
        if (pinned is not null && GoTime.TryParseRfc3339(pinned, out GoTime t))
        {
            return t;
        }
        return GoTime.Now();
    }

    internal static string FormatCreatedAt(GoTime created) =>
        created.IsZero() ? "" : GoTimeLayout.Format(created.UTC(), "2006-01-02 15:04:05 -0700 MST");

    internal static string CreatedSince(GoTime created, GoTime now) =>
        created.IsZero() ? "N/A" : HumanDuration(now.Sub(created)) + " ago";

    internal static string HumanDuration(long d)
    {
        long seconds = d / 1_000_000_000;
        if (seconds < 1)
        {
            return "Less than a second";
        }
        if (seconds == 1)
        {
            return "1 second";
        }
        if (seconds < 60)
        {
            return $"{seconds} seconds";
        }
        long minutes = d / 60_000_000_000;
        if (minutes == 1)
        {
            return "About a minute";
        }
        if (minutes < 60)
        {
            return $"{minutes} minutes";
        }
        double hoursF = HoursOf(d);
        long hours = (long)(hoursF + 0.5);
        if (hours == 1)
        {
            return "About an hour";
        }
        if (hours < 48)
        {
            return $"{hours} hours";
        }
        if (hours < 24 * 7 * 2)
        {
            return $"{hours / 24} days";
        }
        if (hours < 24 * 30 * 2)
        {
            return $"{hours / 24 / 7} weeks";
        }
        if (hours < 24 * 365 * 2)
        {
            return $"{hours / 24 / 30} months";
        }
        return $"{(long)hoursF / 24 / 365} years";
    }

    // time.Duration.Hours: whole hours plus the fraction.
    private static double HoursOf(long d)
    {
        long hour = d / 3_600_000_000_000;
        long nsec = d % 3_600_000_000_000;
        return hour + (nsec / 3.6e12);
    }

    internal static string HumanSize(long size)
    {
        string[] units = ["B", "kB", "MB", "GB", "TB", "PB"];
        double value = size;
        int i = 0;
        while (value >= 1000 && i < units.Length - 1)
        {
            value /= 1000;
            i++;
        }
        return GoG4(value) + units[i];
    }

    /// <summary>fmt's %.4g.</summary>
    internal static string GoG4(double v) => Template.GoFmt.Sprintf("%.4g", [new Template.TV(Template.TV.Float64Type, v)]);

    // ------------------------------------------------------- image_group.go

    private static Command ImageGroupCommand() => new(
        "image",
        [],
        "Manage cached OCI images (ls, pull, push, rm, inspect, tag, save, load, prune).",
        ["rungvx image <ls|pull|push|rm|inspect|tag|save|load|prune> [flags] [args...]"],
        ImageGroupSubcommand);

    private static int ImageGroupSubcommand(CancellationToken ctx, string[] args, CliIO streams)
    {
        if (args.Length == 0)
        {
            PrintImageGroupUsage(streams.Stderr);
            return 2;
        }
        string sub = args[0];
        string[] rest = args[1..];
        switch (sub)
        {
            case "-h" or "--help" or "help":
                PrintImageGroupUsage(streams.Stdout);
                return 0;
            case "ls" or "list":
                return RunImagesCommand(ctx, "image ls", rest, streams.Stdout, streams.Stderr);
            case "pull":
                return PullSubcommand(ctx, rest, streams.Stdout, streams.Stderr);
            case "push":
                return PushSubcommand(ctx, rest, streams.Stdin, streams.Stdout, streams.Stderr);
            case "rm" or "remove" or "rmi":
                return RmiSubcommand(ctx, rest, streams.Stdout, streams.Stderr);
            case "inspect":
                return RunInspectCommand(ctx, "image inspect", rest, streams.Stdout, streams.Stderr);
            case "tag":
                return TagSubcommand(ctx, rest, streams.Stderr);
            case "save":
                return SaveSubcommand(ctx, rest, streams.Stdout, streams.Stderr);
            case "load":
                return LoadSubcommand(ctx, rest, streams.Stdin, streams.Stdout, streams.Stderr);
            case "prune":
                return ImagePruneSubcommand(ctx, rest, streams);
            default:
                Fprintf(streams.Stderr, $"rungvx image: unknown subcommand {GoText.Quote(sub)}\n");
                PrintImageGroupUsage(streams.Stderr);
                return 2;
        }
    }

    private static void PrintImageGroupUsage(Stream w) => Fprintf(w,
        "Usage: rungvx image <subcommand> [flags] [args...]\n" +
        "\n" +
        "Subcommands:\n" +
        "  ls, list    List cached images\n" +
        "  pull        Download an OCI image into the EROFS layer cache\n" +
        "  push        Upload a cached OCI image to a registry\n" +
        "  rm, rmi     Remove one or more cached images\n" +
        "  inspect     Print detailed metadata for one or more images\n" +
        "  tag         Create a tag TARGET that refers to SOURCE\n" +
        "  save        Write one or more images to a tar archive\n" +
        "  load        Load images from a tar archive\n" +
        "  prune       Remove dangling or unused images from the layer cache\n");

    private static int ImagePruneSubcommand(CancellationToken ctx, string[] args, CliIO streams)
    {
        const string cmdName = "image prune";
        FlagSet fs = NewImageFlagSet(cmdName, streams.Stderr);
        ImageCacheFlags cacheFlags = AddImageCacheFlags(fs);
        StringValue platformFlag = fs.String("platform", "", "Target image platform (linux/amd64 or linux/arm64)");
        var all = new BoolValue();
        var force = new BoolValue();
        fs.BoolVar(all, "a", false, "Remove all cached images, not only dangling images");
        fs.BoolVar(all, "all", false, "Remove all cached images, not only dangling images");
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
            ApplyPlatformFlag(fs, platformFlag.Value, cacheFlags.Arch);
        }
        catch (RungvxException e)
        {
            return ImageUsageError(streams.Stderr, cmdName, e.Message);
        }
        string warning = all.Value ? "This will remove all cached images for the selected architecture." : "This will remove all dangling images.";
        try
        {
            if (!ConfirmPrune(streams.Stdin, streams.Stdout, force.Value, warning))
            {
                return 0;
            }
            string resolvedDir = GoText.TrimSpace(cacheFlags.CacheDir.Value);
            if (resolvedDir.Length == 0)
            {
                resolvedDir = LayerCache.DefaultCacheDir();
            }
            if (!Directory.Exists(resolvedDir))
            {
                Fprintln(streams.Stdout, "Total reclaimed space: 0B");
                return 0;
            }
            (LayerCache cache, string arch) = cacheFlags.Open();
            PruneReport report;
            try
            {
                report = cache.PruneImages(new PruneOptions(arch, all.Value));
            }
            catch (PruneException pe)
            {
                WriteImagePruneReport(streams.Stdout, pe.Report);
                return ImageFail(streams.Stderr, cmdName, pe);
            }
            WriteImagePruneReport(streams.Stdout, report);
            Fprintf(streams.Stdout, $"Total reclaimed space: {HumanSize(report.SpaceReclaimed)}\n");
            return 0;
        }
        catch (Exception e) when (IsCliError(e))
        {
            return ImageFail(streams.Stderr, cmdName, e);
        }
    }

    private static void WriteImagePruneReport(Stream w, PruneReport report)
    {
        if (report.Untagged.Count == 0 && report.Deleted.Count == 0)
        {
            return;
        }
        var sb = new System.Text.StringBuilder("Deleted Images:\n");
        foreach (string u in report.Untagged)
        {
            sb.Append("untagged: ").Append(u).Append('\n');
        }
        foreach (string d in report.Deleted)
        {
            sb.Append("deleted: ").Append(d).Append('\n');
        }
        sb.Append('\n');
        Fprintf(w, sb.ToString());
    }

    // ---------------------------------------------------------- inspect.go

    private static Command InspectCommand() => new(
        "inspect",
        [],
        "Print the details of cached images as a JSON array or Go template.\nThe fields follow docker image inspect.",
        ["rungvx inspect [-f|--format TEMPLATE] [-cache-dir DIR] [-arch ARCH] IMAGE..."],
        (ctx, args, streams) => RunInspectCommand(ctx, "inspect", args, streams.Stdout, streams.Stderr));

    private static Dictionary<string, EmptyStruct>? SetOf(HashSet<string>? s) =>
        s is null ? null : s.ToDictionary(k => k, _ => new EmptyStruct(), StringComparer.Ordinal);

    private static InspectOutput NewInspectOutput(OciImage img, List<OciImage> sameID)
    {
        var outv = new InspectOutput
        {
            ID = img.ID,
            RepoTags = [],
            RepoDigests = [],
            Created = img.Created,
            Architecture = img.Architecture,
            Os = img.OS,
            Config = new InspectConfig
            {
                Env = img.Config.Env ?? [],
                Cmd = img.Config.Cmd ?? [],
                Entrypoint = img.Config.Entrypoint ?? [],
                WorkingDir = img.Config.WorkingDir,
                User = img.Config.User,
                ExposedPorts = SetOf(img.Config.ExposedPorts),
                Volumes = SetOf(img.Config.Volumes),
            },
            RootFS = new InspectRootFS { Type = "layers", Layers = img.DiffIDs ?? [] },
            Size = img.Size,
        };
        if (outv.Os.Length == 0)
        {
            outv.Os = "linux";
        }
        foreach (OciImage other in sameID)
        {
            foreach (string tag in other.RepoTags())
            {
                if (!outv.RepoTags.Contains(tag))
                {
                    outv.RepoTags.Add(tag);
                }
            }
            foreach (string d in other.RepoDigests() ?? [])
            {
                if (!outv.RepoDigests.Contains(d))
                {
                    outv.RepoDigests.Add(d);
                }
            }
        }
        outv.RepoTags.Sort(string.CompareOrdinal);
        outv.RepoDigests.Sort(string.CompareOrdinal);
        return outv;
    }

    private static int RunInspectCommand(CancellationToken ctx, string cmdName, string[] args, Stream stdout, Stream stderr)
    {
        FlagSet fs = NewImageFlagSet(cmdName, stderr);
        ImageCacheFlags cacheFlags = AddImageCacheFlags(fs);
        var format = new StringValue();
        fs.StringVar(format, "f", "", "Format output using json (default) or a Go template");
        fs.StringVar(format, "format", "", "Format output using json (default) or a Go template");
        if (ParseImageFlags(fs, args, out int code))
        {
            return code;
        }
        if (fs.NArg() == 0)
        {
            return ImageUsageError(stderr, cmdName, "missing IMAGE argument");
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
        LayerCache? cache;
        string arch;
        bool exists;
        List<OciImage> all = [];
        try
        {
            (cache, arch, exists) = cacheFlags.OpenExisting();
            if (exists)
            {
                all = cache!.ListImages(arch);
            }
        }
        catch (Exception e) when (IsCliError(e))
        {
            return ImageFail(stderr, cmdName, e);
        }
        code = 0;
        var outputs = new List<InspectOutput>();
        foreach (string query in fs.Args())
        {
            if (!exists)
            {
                code = ImageFail(stderr, cmdName, ImageNotFound(query, OciErrors.ErrNotCached));
                continue;
            }
            Selection sel;
            try
            {
                sel = cache!.Select(query, arch);
            }
            catch (Exception e) when (IsCliError(e))
            {
                code = ImageFail(stderr, cmdName, ImageNotFound(query, e));
                continue;
            }
            OciImage img = sel.Images[0];
            List<OciImage> same = [.. all.Where(other => other.ID == img.ID)];
            outputs.Add(NewInspectOutput(img, same));
        }
        if (outputs.Count == 0 && code != 0 && spec is not "" and not "json")
        {
            return code;
        }
        string? usageErr = RenderInspectFormat(stdout, format.Value, outputs);
        if (usageErr is not null)
        {
            return ImageUsageError(stderr, cmdName, usageErr);
        }
        return code;
    }

    // ------------------------------------------------------------- tag.go

    private static Command TagCommand() => new(
        "tag",
        [],
        "Give an image another name.\nThe target can name another repository or registry.",
        ["rungvx tag [-cache-dir DIR] [-arch ARCH] SOURCE TARGET"],
        (ctx, args, streams) => TagSubcommand(ctx, args, streams.Stderr));

    private static int TagSubcommand(CancellationToken ctx, string[] args, Stream stderr)
    {
        FlagSet fs = NewImageFlagSet("tag", stderr);
        ImageCacheFlags cacheFlags = AddImageCacheFlags(fs);
        if (ParseImageFlags(fs, args, out int code))
        {
            return code;
        }
        if (fs.NArg() != 2)
        {
            return ImageUsageError(stderr, "tag", $"want SOURCE and TARGET arguments, got {fs.NArg()}");
        }
        string source = fs.Arg(0), targetName = fs.Arg(1);
        OciReference target;
        try
        {
            target = OciReference.Parse(targetName);
        }
        catch (OciException e)
        {
            return ImageUsageError(stderr, "tag", e.Message);
        }
        if (target.Digest.Length != 0)
        {
            return ImageUsageError(stderr, "tag", $"the target {GoText.Quote(targetName)} must not have a digest");
        }
        try
        {
            (LayerCache? cache, string arch, bool exists) = cacheFlags.OpenExisting();
            if (!exists)
            {
                return ImageFail(stderr, "tag", ImageNotFound(source, OciErrors.ErrNotCached));
            }
            Selection sel;
            try
            {
                sel = cache!.Select(source, arch);
            }
            catch (Exception e) when (IsCliError(e))
            {
                return ImageFail(stderr, "tag", ImageNotFound(source, e));
            }
            cache.Tag(sel.Images[0], target);
            return 0;
        }
        catch (Exception e) when (IsCliError(e))
        {
            return ImageFail(stderr, "tag", e);
        }
    }

    // ------------------------------------------------------------- rmi.go

    private static Command RmiCommand() => new(
        "rmi",
        [],
        "Remove images from the layer cache.\n" +
        "A name removes one tag. An image ID with several tags needs -f.\n" +
        "The command deletes layer files that no other image uses.",
        ["rungvx rmi [-f] [-cache-dir DIR] [-arch ARCH] IMAGE..."],
        (ctx, args, streams) => RmiSubcommand(ctx, args, streams.Stdout, streams.Stderr));

    internal static Exception ImageNotFound(string query, Exception err)
    {
        if (OciErrors.Is(err, OciErrors.ErrNotCached))
        {
            return new RungvxException("no such image: " + query, err);
        }
        if (OciErrors.Is(err, OciErrors.ErrAmbiguousImage))
        {
            return new RungvxException($"the ID prefix {GoText.Quote(query)} matches several images: use more digits", err);
        }
        return err;
    }

    private static int RmiSubcommand(CancellationToken ctx, string[] args, Stream stdout, Stream stderr)
    {
        FlagSet fs = NewImageFlagSet("rmi", stderr);
        ImageCacheFlags cacheFlags = AddImageCacheFlags(fs);
        var force = new BoolValue();
        fs.BoolVar(force, "f", false, "Remove an image ID that has several tags");
        fs.BoolVar(force, "force", false, "Remove an image ID that has several tags");
        if (ParseImageFlags(fs, args, out int code))
        {
            return code;
        }
        if (fs.NArg() == 0)
        {
            return ImageUsageError(stderr, "rmi", "missing IMAGE argument");
        }
        LayerCache? cache;
        string arch;
        bool exists;
        try
        {
            (cache, arch, exists) = cacheFlags.OpenExisting();
        }
        catch (Exception e) when (IsCliError(e))
        {
            return ImageFail(stderr, "rmi", e);
        }
        code = 0;
        foreach (string query in fs.Args())
        {
            if (!exists)
            {
                code = ImageFail(stderr, "rmi", ImageNotFound(query, OciErrors.ErrNotCached));
                continue;
            }
            (RemoveReport report, Exception? err) = RemoveImage(cache!, query, arch, force.Value);
            var sb = new System.Text.StringBuilder();
            foreach (string name in report.Untagged)
            {
                sb.Append("Untagged: ").Append(name).Append('\n');
            }
            foreach (string id in report.Deleted)
            {
                sb.Append("Deleted: ").Append(id).Append('\n');
            }
            Fprintf(stdout, sb.ToString());
            if (err is not null)
            {
                code = ImageFail(stderr, "rmi", err);
            }
        }
        return code;
    }

    private static (RemoveReport Report, Exception? Err) RemoveImage(LayerCache cache, string query, string arch, bool force)
    {
        Selection sel;
        try
        {
            sel = cache.Select(query, arch);
        }
        catch (Exception e) when (IsCliError(e))
        {
            return (new RemoveReport(), ImageNotFound(query, e));
        }
        if (sel.Ref is { } r && r.Digest.Length == 0)
        {
            try
            {
                return (cache.Untag(sel.Images[0], r.Tag), null);
            }
            catch (Exception e) when (IsCliError(e))
            {
                return (new RemoveReport(), e);
            }
        }
        if (sel.Ref is null && !force)
        {
            int tags = sel.Images.Sum(img => img.Tags.Count);
            if (tags > 1)
            {
                return (new RemoveReport(), new RungvxException(
                    $"conflict: unable to delete {ShortImageID(sel.Images[0].ID)} (must be forced) - image is referenced in multiple repositories"));
            }
        }
        var total = new RemoveReport();
        var errs = new List<Exception>();
        foreach (OciImage img in sel.Images)
        {
            try
            {
                RemoveReport report = cache.Remove(img);
                total.Untagged.AddRange(report.Untagged);
                total.Deleted.AddRange(report.Deleted);
            }
            catch (Exception e) when (IsCliError(e))
            {
                errs.Add(e);
            }
        }
        return (total, JoinErrors(errs));
    }

    /// <summary>errors.Join: null for no errors, the messages joined by newlines otherwise.</summary>
    internal static Exception? JoinErrors(List<Exception> errs) => errs.Count switch
    {
        0 => null,
        _ => new RungvxException(string.Join("\n", errs.Select(e => e.Message)), errs[0]),
    };

    // ------------------------------------------------------------ pull.go

    private static Command PullCommand() => new(
        "pull",
        [],
        "Download an OCI image into the EROFS layer cache.\n" +
        "The argument is a Docker image reference or an image archive file.\n" +
        "The reference names its registry, as in ghcr.io/org/img:v1 or name@sha256:...",
        ["rungvx pull [flags] <image-or-archive>"],
        (ctx, args, streams) => PullSubcommand(ctx, args, streams.Stdout, streams.Stderr));

    private static int PullSubcommand(CancellationToken ctx, string[] args, Stream stdout, Stream stderr)
    {
        FlagSet fs = NewImageFlagSet("pull", stderr);
        ImageCacheFlags cacheFlags = AddImageCacheFlags(fs);
        StringValue platformFlag = fs.String("platform", "", "Target image platform (linux/amd64 or linux/arm64)");
        StringValue registryURLFlag = fs.String("registry-url", "", "OCI registry base URL that replaces the registry of the reference");
        BoolValue keepBlobs = AddKeepBlobsFlag(fs);
        MultiStringFlag hostDNS = AddHostDNSFlag(fs);
        if (ParseImageFlags(fs, args, out int code))
        {
            return code;
        }
        string[] remaining = fs.Args();
        if (remaining.Length == 0)
        {
            return ImageUsageError(stderr, "pull", "missing <image-or-archive> argument");
        }
        string target = remaining[0];
        string registryURL = GoText.TrimSpace(registryURLFlag.Value);
        try
        {
            ApplyPlatformFlag(fs, platformFlag.Value, cacheFlags.Arch);
        }
        catch (RungvxException e)
        {
            return ImageUsageError(stderr, "pull", e.Message);
        }
        LayerCache cache;
        string arch;
        try
        {
            (cache, arch) = cacheFlags.OpenPullCache(hostDNS.Items);
        }
        catch (Exception e) when (IsCliError(e))
        {
            return ImageFail(stderr, "pull", e);
        }
        cache.KeepBlobs = keepBlobs.Value;
        if (File.Exists(target))
        {
            try
            {
                using ResolvedImage resolved = GvxSdk.ResolveImage(ctx, cache, registryURL, target, arch);
                int layerCount = resolved.LayerDigests.Count;
                resolved.Dispose();
                Fprintf(stdout, $"pulled {target} ({layerCount} EROFS layers cached in {cache.Dir})\n");
                return 0;
            }
            catch (Exception e) when (IsCliError(e))
            {
                return ImageFail(stderr, "pull", e);
            }
        }
        OciReference r;
        string baseURL = registryURL;
        try
        {
            if (registryURL.Length != 0)
            {
                r = OciReference.ParseAt(target, registryURL);
            }
            else
            {
                r = OciReference.Parse(target);
                baseURL = r.BaseURL();
            }
        }
        catch (OciException e)
        {
            return ImageUsageError(stderr, "pull", e.Message);
        }
        cache.CachedDigest(baseURL, r.Repository, r.ManifestReference(), arch, out string before);
        string label = r.Digest.Length != 0 ? r.Digest : r.Tag;
        Fprintf(stdout, $"{label}: Pulling from {r.Repository}\n");
        string digest;
        try
        {
            using ResolvedImage resolved = GvxSdk.ResolveImage(ctx, cache, registryURL, target, arch);
            digest = resolved.ManifestDigest;
        }
        catch (Exception e) when (IsCliError(e))
        {
            return ImageFail(stderr, "pull", e);
        }
        string status = "Downloaded newer image for " + r.Familiar();
        if (before.Length != 0 && before == digest)
        {
            status = "Image is up to date for " + r.Familiar();
        }
        Fprintf(stdout, $"Digest: {digest}\nStatus: {status}\n{r}\n");
        return 0;
    }

    // ----------------------------------------------------------- login.go

    private static IEnumerable<Command> LoginCommands()
    {
        yield return new Command(
            "login",
            [],
            "Log in to a registry and store the credentials in the Docker config.\n" +
            "Without a registry the command uses Docker Hub. It reads the password without echo from a terminal,\n" +
            "and one line from standard input otherwise.",
            ["rungvx login [-u USER] [-p PASSWORD | --password-stdin] [REGISTRY]"],
            (ctx, args, streams) => LoginSubcommand(ctx, args, streams.Stdin, streams.Stdout, streams.Stderr));
        yield return new Command(
            "logout",
            [],
            "Remove the stored credentials of a registry. Without a registry the command uses Docker Hub.",
            ["rungvx logout [REGISTRY]"],
            (ctx, args, streams) => LogoutSubcommand(ctx, args, streams.Stdout, streams.Stderr));
    }

    private static int LoginSubcommand(CancellationToken ctx, string[] args, Stream? stdin, Stream stdout, Stream stderr)
    {
        FlagSet fs = NewImageFlagSet("login", stderr);
        var username = new StringValue();
        var password = new StringValue();
        fs.StringVar(username, "u", "", "User name");
        fs.StringVar(username, "username", "", "User name");
        fs.StringVar(password, "p", "", "Password. Prefer --password-stdin, because a command line is visible to other users");
        fs.StringVar(password, "password", "", "Password. Prefer --password-stdin, because a command line is visible to other users");
        BoolValue passwordStdin = fs.Bool("password-stdin", false, "Read the password from standard input");
        if (ParseImageFlags(fs, args, out int code))
        {
            return code;
        }
        if (fs.NArg() > 1)
        {
            return ImageUsageError(stderr, "login", $"at most one REGISTRY argument, got {fs.NArg()}");
        }
        if (passwordStdin.Value && password.Value.Length != 0)
        {
            return ImageUsageError(stderr, "login", "--password and --password-stdin are mutually exclusive");
        }
        if (passwordStdin.Value && username.Value.Length == 0)
        {
            return ImageUsageError(stderr, "login", "--password-stdin needs --username");
        }
        if (password.Value.Length != 0)
        {
            Fprintln(stderr, "WARNING! Using --password via the CLI is insecure. Use --password-stdin.");
        }
        string server = fs.Arg(0);
        stdin ??= new MemoryStream();
        string user = username.Value;
        string pass = password.Value;
        if (user.Length == 0)
        {
            if (IsTerminalStdin(stdin))
            {
                Fprintf(stderr, "Username: ");
            }
            try
            {
                user = Terminal.ReadLine(stdin);
            }
            catch (IOException e)
            {
                return ImageFail(stderr, "login", "read the user name: " + e.Message);
            }
        }
        if (pass.Length == 0)
        {
            try
            {
                if (passwordStdin.Value)
                {
                    using var ms = new MemoryStream();
                    stdin.CopyTo(ms);
                    pass = System.Text.Encoding.UTF8.GetString(ms.ToArray()).TrimEnd('\r', '\n');
                }
                else
                {
                    pass = Terminal.ReadPassword(stdin, IsTerminalStdin(stdin) ? Terminal.StdStream.Stdin : Terminal.StdStream.None, TextOut(stderr));
                }
            }
            catch (Exception e) when (e is IOException or OciException)
            {
                return ImageFail(stderr, "login", "read the password: " + e.Message);
            }
        }
        if (user.Length == 0 || pass.Length == 0)
        {
            return ImageUsageError(stderr, "login", "a user name and a password are required");
        }
        try
        {
            CredentialStore.Login(new CredentialStore(), null, server, new Credentials(user, pass, ""), ctx);
        }
        catch (Exception e) when (IsCliError(e))
        {
            return ImageFail(stderr, "login", e);
        }
        Fprintln(stdout, "Login Succeeded");
        return 0;
    }

    private static int LogoutSubcommand(CancellationToken ctx, string[] args, Stream stdout, Stream stderr)
    {
        FlagSet fs = NewImageFlagSet("logout", stderr);
        if (ParseImageFlags(fs, args, out int code))
        {
            return code;
        }
        if (fs.NArg() > 1)
        {
            return ImageUsageError(stderr, "logout", $"at most one REGISTRY argument, got {fs.NArg()}");
        }
        string server = fs.Arg(0);
        try
        {
            string key = CredentialStore.RegistryConfigKey(server);
            bool found = CredentialStore.Logout(new CredentialStore(), server, ctx);
            Fprintf(stdout, found ? $"Removing login credentials for {key}\n" : $"Not logged in to {key}\n");
            return 0;
        }
        catch (Exception e) when (IsCliError(e))
        {
            return ImageFail(stderr, "logout", e);
        }
    }

    /// <summary>Errors a command reports with its Go text, as opposed to programming errors.</summary>
    internal static bool IsCliError(Exception e) =>
        e is RungvxException or OciException or GvxException or IOException or UnauthorizedAccessException
            or Gvx.Tuning.TuningException or Gvx.Runsc.RunscException or OperationCanceledException or GvxUnportedException;
}
