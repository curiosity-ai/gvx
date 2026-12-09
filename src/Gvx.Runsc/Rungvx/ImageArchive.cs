// Port of pkg/rungvx/load.go, save.go, push.go, push_auth_unix.go, and
// push_auth_other.go.

using System.Globalization;
using Gvx.Oci;
using Gvx.Runsc;
using OciImage = Gvx.Oci.Image;
using OciReference = Gvx.Oci.Reference;

namespace Gvx.Rungvx;

public static partial class Rungvx
{
    private const int MaxAuthPayloadBytes = 64 << 10;

    // -------------------------------------------------------------- load.go

    private static Command LoadCommand() => new(
        "load",
        [],
        "Load images from an OCI image layout or docker save archive.\n" +
        "The archive can be gzip or zstd compressed. The command reads standard input without -i.",
        ["rungvx load [-i FILE] [-q] [-keep-blobs] [-cache-dir DIR] [-arch ARCH]"],
        (ctx, args, s) => LoadSubcommand(ctx, args, s.Stdin, s.Stdout, s.Stderr));

    private static int LoadSubcommand(CancellationToken ctx, string[] args, Stream? stdin, Stream stdout, Stream stderr)
    {
        FlagSet fs = NewImageFlagSet("load", stderr);
        ImageCacheFlags cacheFlags = AddImageCacheFlags(fs);
        var input = new StringValue();
        var quiet = new BoolValue();
        fs.StringVar(input, "i", "", "Read the archive from FILE instead of standard input");
        fs.StringVar(input, "input", "", "Read the archive from FILE instead of standard input");
        fs.BoolVar(quiet, "q", false, "Suppress the output");
        fs.BoolVar(quiet, "quiet", false, "Suppress the output");
        BoolValue keepBlobs = AddKeepBlobsFlag(fs);
        if (ParseImageFlags(fs, args, out int code))
        {
            return code;
        }
        if (fs.NArg() != 0)
        {
            return ImageUsageError(stderr, "load", $"unexpected argument {GoText.Quote(fs.Arg(0))}");
        }
        Stream? source = stdin;
        FileStream? f = null;
        if (input.Value.Length != 0)
        {
            try
            {
                f = new FileStream(input.Value, FileMode.Open, FileAccess.Read, FileShare.ReadWrite, 1);
            }
            catch (Exception e) when (e is IOException or UnauthorizedAccessException)
            {
                return ImageFail(stderr, "load", OciErrors.PathError("open", input.Value, e));
            }
            source = f;
        }
        else if (stdin is null || IsTerminalStdin(stdin))
        {
            return ImageUsageError(stderr, "load", "no archive on standard input: use -i FILE or pipe an archive");
        }
        try
        {
            (LayerCache cache, string arch) = cacheFlags.Open();
            cache.KeepBlobs = keepBlobs.Value;
            List<LoadedImage> images = LayerCache.LoadArchive(source!, cache, arch);
            if (quiet.Value)
            {
                return 0;
            }
            var sb = new System.Text.StringBuilder();
            foreach (LoadedImage img in images)
            {
                if (img.Names.Count == 0)
                {
                    sb.Append("Loaded image ID: ").Append(img.ID).Append('\n');
                    continue;
                }
                foreach (OciReference name in img.Names)
                {
                    sb.Append("Loaded image: ").Append(name.Familiar()).Append('\n');
                }
            }
            Fprintf(stdout, sb.ToString());
            return 0;
        }
        catch (Exception e) when (IsCliError(e))
        {
            return ImageFail(stderr, "load", e);
        }
        finally
        {
            f?.Dispose();
        }
    }

    // -------------------------------------------------------------- save.go

    private static Command SaveCommand() => new(
        "save",
        [],
        "Write images to a tar archive that is an OCI image layout and a docker save archive.\n" +
        "The command reads kept layer blobs from the local cache first and fetches only missing blobs from the origin registry.\n" +
        "Pull or load images with -keep-blobs to save any image offline.",
        ["rungvx save [-o FILE] [-cache-dir DIR] [-arch ARCH] IMAGE..."],
        (ctx, args, s) => SaveSubcommand(ctx, args, s.Stdout, s.Stderr));

    private static int SaveSubcommand(CancellationToken ctx, string[] args, Stream stdout, Stream stderr)
    {
        FlagSet fs = NewImageFlagSet("save", stderr);
        ImageCacheFlags cacheFlags = AddImageCacheFlags(fs);
        var output = new StringValue();
        fs.StringVar(output, "o", "", "Write the archive to FILE instead of standard output");
        fs.StringVar(output, "output", "", "Write the archive to FILE instead of standard output");
        MultiStringFlag hostDNS = AddHostDNSFlag(fs);
        if (ParseImageFlags(fs, args, out int code))
        {
            return code;
        }
        if (fs.NArg() == 0)
        {
            return ImageUsageError(stderr, "save", "missing IMAGE argument");
        }
        if (output.Value.Length == 0 && IsTerminalStdout(stdout))
        {
            return ImageUsageError(stderr, "save", "refusing to write an archive to a terminal: use -o FILE or redirect standard output");
        }
        try
        {
            (LayerCache? cache, string arch, bool exists) = cacheFlags.OpenExistingPullCache(hostDNS.Items);
            if (!exists)
            {
                return ImageFail(stderr, "save", ImageNotFound(fs.Arg(0), OciErrors.ErrNotCached));
            }
            var targets = new List<SaveTarget>();
            foreach (string query in fs.Args())
            {
                Selection sel;
                try
                {
                    sel = cache!.Select(query, arch);
                }
                catch (Exception e) when (IsCliError(e))
                {
                    return ImageFail(stderr, "save", ImageNotFound(query, e));
                }
                var names = new List<OciReference>();
                if (sel.Ref is { } r && r.Tag.Length != 0)
                {
                    names.Add(r with { Digest = "" });
                }
                targets.Add(new SaveTarget(sel.Images[0], names));
            }
            SaveArchive(ctx, cache!, targets, output.Value, stdout);
            return 0;
        }
        catch (Exception e) when (IsCliError(e))
        {
            return ImageFail(stderr, "save", e);
        }
    }

    private static void SaveArchive(CancellationToken ctx, LayerCache cache, List<SaveTarget> targets, string output, Stream stdout)
    {
        string dir = output.Length != 0 ? GoPathDir(output) : Path.GetTempPath();
        FileStream tmp;
        string tmpName;
        try
        {
            (tmp, tmpName) = CreateTemp(dir, ".rungvx-save-", ".tmp");
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException)
        {
            throw new RungvxException("create a temporary archive file: " + OciErrors.PathError("open", Path.Join(dir, ".rungvx-save-*.tmp"), e).Message, e);
        }
        bool published = false;
        try
        {
            cache.SaveImages(tmp, null, targets, ctx);
            try
            {
                tmp.Flush(flushToDisk: true);
            }
            catch (IOException e)
            {
                throw new RungvxException($"sync {tmpName}: {e.Message}", e);
            }
            if (output.Length == 0)
            {
                tmp.Seek(0, SeekOrigin.Begin);
                try
                {
                    tmp.CopyTo(stdout);
                }
                catch (IOException e)
                {
                    throw new RungvxException("write the archive: " + e.Message, e);
                }
                return;
            }
            tmp.Dispose();
            if (!OperatingSystem.IsWindows())
            {
                File.SetUnixFileMode(tmpName, UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.GroupRead | UnixFileMode.OtherRead);
            }
            try
            {
                File.Move(tmpName, output, overwrite: true);
            }
            catch (Exception e) when (e is IOException or UnauthorizedAccessException)
            {
                throw new RungvxException($"write {output}: {OciErrors.PathError("rename", tmpName, e).Message}", e);
            }
            published = true;
        }
        finally
        {
            if (!published)
            {
                tmp.Dispose();
                try
                {
                    File.Delete(tmpName);
                }
                catch (IOException)
                {
                }
            }
        }
    }

    /// <summary>os.CreateTemp(dir, prefix+"*"+suffix): mode 0600, a random decimal in place of the star.</summary>
    internal static (FileStream F, string Name) CreateTemp(string dir, string prefix, string suffix)
    {
        for (int i = 0; ; i++)
        {
            string name = Path.Join(dir, prefix + ((uint)Random.Shared.Next()).ToString(CultureInfo.InvariantCulture) + suffix);
            try
            {
                var opts = new FileStreamOptions { Mode = FileMode.CreateNew, Access = FileAccess.ReadWrite, Share = FileShare.ReadWrite | FileShare.Delete };
                if (!OperatingSystem.IsWindows())
                {
                    opts.UnixCreateMode = UnixFileMode.UserRead | UnixFileMode.UserWrite;
                }
                return (new FileStream(name, opts), name);
            }
            catch (IOException) when (File.Exists(name) && i < 10000)
            {
            }
        }
    }

    /// <summary>filepath.Dir.</summary>
    internal static string GoPathDir(string p) => OperatingSystem.IsWindows() ? GoPathWindows.Dir(p) : GoPath.Dir(p);

    // -------------------------------------------------------------- push.go

    private static Command PushCommand() => new(
        "push",
        [],
        "Upload a cached OCI image to a registry.\n" +
        "The command skips blobs the target registry already holds and uses cross-repository mounts when possible.\n" +
        "Credentials come from the Docker config store, or per-request via --password-stdin, --auth-stdin, or --auth-fd.",
        ["rungvx push [flags] IMAGE [TARGET]"],
        (ctx, args, s) => PushSubcommand(ctx, args, s.Stdin, s.Stdout, s.Stderr));

    private static int PushSubcommand(CancellationToken ctx, string[] args, Stream? stdin, Stream stdout, Stream stderr)
    {
        FlagSet fs = NewImageFlagSet("push", stderr);
        ImageCacheFlags cacheFlags = AddImageCacheFlags(fs);
        StringValue platformFlag = fs.String("platform", "", "Target image platform (linux/amd64 or linux/arm64)");
        StringValue registryURLFlag = fs.String("registry-url", "", "OCI registry base URL that replaces the registry of the target reference");
        MultiStringFlag hostDNS = AddHostDNSFlag(fs);
        var quiet = new BoolValue();
        fs.BoolVar(quiet, "q", false, "Print only the pushed manifest digest");
        fs.BoolVar(quiet, "quiet", false, "Print only the pushed manifest digest");
        var username = new StringValue();
        fs.StringVar(username, "u", "", "Registry user name (use with --password-stdin)");
        fs.StringVar(username, "username", "", "Registry user name (use with --password-stdin)");
        BoolValue passwordStdin = fs.Bool("password-stdin", false, "Read the registry password from standard input (requires --username)");
        BoolValue authStdin = fs.Bool("auth-stdin", false, "Read Docker X-Registry-Auth JSON (or base64 JSON) from standard input");
        IntValue authFD = fs.Int("auth-fd", -1, "Read Docker X-Registry-Auth JSON (or base64 JSON) from inherited file descriptor N (>= 3)");
        if (ParseImageFlags(fs, args, out int code))
        {
            return code;
        }
        if (fs.NArg() is < 1 or > 2)
        {
            return ImageUsageError(stderr, "push", $"want IMAGE [TARGET], got {fs.NArg()} arguments");
        }
        try
        {
            ApplyPlatformFlag(fs, platformFlag.Value, cacheFlags.Arch);
        }
        catch (RungvxException e)
        {
            return ImageUsageError(stderr, "push", e.Message);
        }
        bool authFDSet = FlagVisited(fs, "auth-fd");
        Credentials? creds;
        try
        {
            creds = ReadPushCredentials(username.Value, passwordStdin.Value, authStdin.Value, authFD.Value, authFDSet, stdin);
        }
        catch (PushUsageException e)
        {
            return ImageUsageError(stderr, "push", e.Message);
        }
        catch (Exception e) when (IsCliError(e))
        {
            return ImageFail(stderr, "push", e);
        }
        try
        {
            (LayerCache? cache, string arch, bool exists) = cacheFlags.OpenExistingPullCache(hostDNS.Items);
            string registryURL = GoText.TrimSpace(registryURLFlag.Value);
            string imageArg = fs.Arg(0);
            if (!exists)
            {
                return ImageFail(stderr, "push", ImageNotFound(imageArg, OciErrors.ErrNotCached));
            }
            Selection? sel = null;
            Exception? selErr = null;
            try
            {
                sel = cache!.Select(imageArg, arch);
            }
            catch (Exception e) when (IsCliError(e))
            {
                selErr = e;
            }
            if (selErr is not null && OciErrors.Is(selErr, OciErrors.ErrNotCached) && registryURL.Length != 0)
            {
                try
                {
                    OciReference altRef = OciReference.ParseAt(imageArg, registryURL);
                    sel = cache!.Select(altRef.Familiar(), arch);
                    selErr = null;
                }
                catch (Exception e) when (IsCliError(e))
                {
                }
            }
            if (selErr is not null)
            {
                return ImageFail(stderr, "push", ImageNotFound(imageArg, selErr));
            }
            OciReference target;
            try
            {
                if (fs.NArg() == 2)
                {
                    target = registryURL.Length != 0 ? OciReference.ParseAt(fs.Arg(1), registryURL) : OciReference.Parse(fs.Arg(1));
                }
                else if (sel!.Ref is null)
                {
                    return ImageUsageError(stderr, "push", "push by image ID requires a TARGET reference");
                }
                else if (registryURL.Length != 0)
                {
                    target = OciReference.ParseAt(imageArg, registryURL);
                }
                else
                {
                    target = sel.Ref.Value;
                }
            }
            catch (OciException e)
            {
                return ImageUsageError(stderr, "push", e.Message);
            }
            OciImage selected = SelectImageForPush(sel!.Images, target, registryURL);
            if (!quiet.Value)
            {
                Fprintf(stdout, $"The push refers to repository [{target.FamiliarName()}]\n");
            }
            var opts = new PushOptions { BaseURL = registryURL, Credentials = creds };
            if (!quiet.Value)
            {
                opts.Progress = ev =>
                {
                    if (ev.Kind == "manifest")
                    {
                        return;
                    }
                    string label = ShortImageID(ev.Digest);
                    string? line = ev.Status switch
                    {
                        "exists" => $"{label}: Layer already exists\n",
                        "mounted" => $"{label}: Mounted\n",
                        "pushed" => $"{label}: Pushed\n",
                        _ => null,
                    };
                    if (line is not null)
                    {
                        Fprintf(stdout, line);
                    }
                };
            }
            PushResult res = cache!.PushImage(selected, target, opts, ctx);
            if (quiet.Value)
            {
                Fprintln(stdout, res.Digest);
                return 0;
            }
            Fprintf(stdout, $"{target.ManifestReference()}: digest: {res.Digest}\n");
            return 0;
        }
        catch (Exception e) when (IsCliError(e))
        {
            return ImageFail(stderr, "push", e);
        }
    }

    private static OciImage SelectImageForPush(List<OciImage> images, OciReference target, string registryURL)
    {
        string targetBase = GoText.TrimSpace(registryURL).TrimEnd('/');
        if (targetBase.Length == 0)
        {
            targetBase = target.BaseURL();
        }
        OciImage? fallback = null;
        foreach (OciImage img in images)
        {
            if (img.FromArchive || !img.Named)
            {
                continue;
            }
            if (GoText.EqualFold(img.BaseURL.TrimEnd('/'), targetBase))
            {
                return img;
            }
            fallback ??= img;
        }
        return fallback ?? images[0];
    }

    /// <summary>A usage error of readPushCredentials.</summary>
    private sealed class PushUsageException(string message) : RungvxException(message);

    private static Credentials? ReadPushCredentials(string username, bool passwordStdin, bool authStdin, long authFD, bool authFDSet, Stream? stdin)
    {
        int modes = (passwordStdin ? 1 : 0) + (authStdin ? 1 : 0) + (authFDSet ? 1 : 0);
        if (modes > 1)
        {
            throw new PushUsageException("--password-stdin, --auth-stdin, and --auth-fd are mutually exclusive");
        }
        if (username.Length != 0 && !passwordStdin)
        {
            throw new PushUsageException("--username requires --password-stdin");
        }
        if (passwordStdin && username.Length == 0)
        {
            throw new PushUsageException("--password-stdin requires --username");
        }
        if (modes == 0)
        {
            return null;
        }
        if (passwordStdin)
        {
            if (stdin is null)
            {
                throw new PushUsageException("--password-stdin requires input on standard input");
            }
            byte[] raw = ReadBoundedAuth(stdin, "standard input");
            string password = System.Text.Encoding.UTF8.GetString(raw).TrimEnd('\r', '\n');
            if (password.Length == 0)
            {
                throw new PushUsageException("password read from standard input is empty");
            }
            return new Credentials(username, password, "");
        }
        if (authStdin)
        {
            if (stdin is null)
            {
                throw new PushUsageException("--auth-stdin requires input on standard input");
            }
            return LayerCache.ParseAuthConfig(ReadBoundedAuth(stdin, "standard input"));
        }
        if (authFD < 3)
        {
            throw new PushUsageException($"--auth-fd must be >= 3, got {authFD}");
        }
        return LayerCache.ParseAuthConfig(ReadAuthFD(authFD));
    }

    private static byte[] ReadBoundedAuth(Stream r, string source)
    {
        using var ms = new MemoryStream();
        byte[] buf = new byte[8192];
        try
        {
            while (ms.Length <= MaxAuthPayloadBytes)
            {
                int n = r.Read(buf, 0, (int)Math.Min(buf.Length, MaxAuthPayloadBytes + 1 - ms.Length));
                if (n == 0)
                {
                    break;
                }
                ms.Write(buf, 0, n);
            }
        }
        catch (IOException e)
        {
            throw new RungvxException($"read auth credentials from {source}: {e.Message}", e);
        }
        if (ms.Length > MaxAuthPayloadBytes)
        {
            throw new RungvxException($"auth credentials from {source} exceed {MaxAuthPayloadBytes} bytes");
        }
        return ms.ToArray();
    }

    // push_auth_unix.go and push_auth_other.go.
    private static byte[] ReadAuthFD(long fd)
    {
        if (OperatingSystem.IsWindows())
        {
            throw new RungvxException("--auth-fd is supported only on Unix hosts; use --auth-stdin or --password-stdin");
        }
        using var f = new FileStream(new Microsoft.Win32.SafeHandles.SafeFileHandle((nint)fd, ownsHandle: true), FileAccess.Read, 1);
        return ReadBoundedAuth(f, $"fd {fd}");
    }
}
