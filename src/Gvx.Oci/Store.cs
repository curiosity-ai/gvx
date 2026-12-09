// Port of pkg/oci/store.go and pkg/oci/prune.go.

using Gvx.Time;
using DigestOps = Gvx.Oci.Digest;

namespace Gvx.Oci;

/// <summary>Image is one cached image under one repository.</summary>
public sealed record Image
{
    public string BaseURL { get; init; } = "";
    public string Repository { get; init; } = "";
    public string Architecture { get; init; } = "";
    public string Digest { get; init; } = "";

    /// <summary>The digest of the image config.</summary>
    public string ID { get; init; } = "";

    /// <summary>The tags that name the image, sorted.</summary>
    public List<string> Tags { get; set; } = [];

    /// <summary>Whether a reference by digest names the image.</summary>
    public bool Pinned { get; set; }

    public string OS { get; set; } = "";

    /// <summary>The creation time of the config; zero when it has none.</summary>
    public GoTime Created { get; set; }

    /// <summary>The sum of the sizes of the cached layer images.</summary>
    public long Size { get; set; }

    public List<string> LayerDigests { get; set; } = [];

    public List<string>? DiffIDs { get; set; }

    public RuntimeConfig Config { get; init; } = new();

    /// <summary>"archive" for an image from an archive, or empty.</summary>
    public string Source { get; init; } = "";

    internal ImageRecord Record { get; init; } = new();

    internal bool LegacyTagged { get; set; }

    /// <summary>FromArchive.</summary>
    public bool FromArchive => Source == LayerCache.SourceArchive;

    /// <summary>Named: whether the image has a repository.</summary>
    public bool Named => Repository != "";

    /// <summary>Registry: the registry name, "docker.io" for Docker Hub.</summary>
    public string Registry => Reference.RegistryOfBaseURL(BaseURL);

    /// <summary>Reference: the reference of the image under a tag (a digest gives a pinned reference).</summary>
    public Reference ReferenceOf(string tag)
    {
        Reference r = Reference.Of(BaseURL, Repository);
        return DigestOps.IsDigestRef(tag) ? r with { Digest = tag } : r with { Tag = tag };
    }

    /// <summary>Name: the repository as users write it; empty for an unnamed image.</summary>
    public string Name => Named ? Reference.Of(BaseURL, Repository).FamiliarName() : "";

    /// <summary>RepoTags: "name:tag" of every tag.</summary>
    public List<string> RepoTags() => Tags.Select(t => ReferenceOf(t).Familiar()).ToList();

    /// <summary>RepoDigests: "name@digest" for an image from a registry.</summary>
    public List<string>? RepoDigests() => !Named || FromArchive ? null : [ReferenceOf(Digest).Familiar()];

    /// <summary>Referenced: whether a tag or digest names the image.</summary>
    public bool Referenced => Tags.Count > 0 || Pinned || LegacyTagged;

    internal (string baseURL, string repository) BlobSource()
    {
        if (FromArchive)
        {
            throw OciErrors.Wrap("oci: the image has no registry source for its original layers: it came from an archive", OciErrors.ErrNoRegistrySource);
        }
        if (Record.OriginRepository != "")
        {
            return (Record.OriginBaseURL, Record.OriginRepository);
        }
        if (!Named)
        {
            throw OciErrors.Wrap("oci: the image has no registry source for its original layers: it has no repository", OciErrors.ErrNoRegistrySource);
        }
        return (BaseURL, Repository);
    }

    internal static string ImageKey(string baseURL, string repository, string digest) =>
        baseURL.ToLowerInvariant() + "\0" + repository + "\0" + digest;

    internal string Key => ImageKey(BaseURL, Repository, Digest);
}

/// <summary>Selection: the result of Select.</summary>
public sealed record Selection(List<Image> Images, Reference? Ref);

/// <summary>RemoveReport lists what a removal changed.</summary>
public sealed class RemoveReport
{
    public List<string> Untagged { get; } = [];
    public List<string> Deleted { get; } = [];
}

/// <summary>PruneOptions configures PruneImages.</summary>
public sealed record PruneOptions(string Arch = "", bool All = false);

/// <summary>PruneReport summarizes what PruneImages reclaimed.</summary>
public sealed class PruneReport
{
    public List<string> Untagged { get; } = [];
    public List<string> Deleted { get; } = [];
    public long SpaceReclaimed { get; set; }
}

/// <summary>CacheDiskUsage summarizes cached images and layer storage.</summary>
public readonly record struct CacheDiskUsage(int TotalImages, int ActiveImages, long TotalBytes, long ReclaimableBytes);

/// <summary>The image store of a LayerCache: list, select, tag, remove, prune.</summary>
public sealed partial class LayerCache
{
    private const int MinIDPrefix = 4;

    private sealed record StoredTag(string Path, TagRecord Rec);

    private List<StoredTag> ReadTagRecords()
    {
        List<string> names;
        try
        {
            names = ReadDirNames(_dir);
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException)
        {
            throw new OciException("oci: list cache directory: " + OciErrors.PathError("open", _dir, e).Message, e);
        }
        var tags = new List<StoredTag>();
        foreach (string name in names)
        {
            if (!name.StartsWith(TagPrefix, StringComparison.Ordinal) || !name.EndsWith(CacheJSONSuffix, StringComparison.Ordinal))
            {
                continue;
            }
            string path = Path.Join(_dir, name);
            TagRecord rec;
            try
            {
                rec = TagRecord.Parse(FileOps.ReadFileShared(path));
            }
            catch (Exception e) when (e is IOException or GoJsonException)
            {
                continue;
            }
            if (!DigestOps.IsDigestRef(rec.Digest))
            {
                continue;
            }
            if (rec.Named && TagRecordPath(rec.BaseURL, rec.Repository, rec.Tag, rec.Architecture) != path)
            {
                continue;
            }
            tags.Add(new StoredTag(path, rec));
        }
        return tags;
    }

    private List<string> ListDir()
    {
        try
        {
            return ReadDirNames(_dir);
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException)
        {
            throw new OciException("oci: list cache directory: " + OciErrors.PathError("open", _dir, e).Message, e);
        }
    }

    /// <summary>ListImages: the cached images for arch, newest first.</summary>
    public List<Image> ListImages(string arch)
    {
        arch = Pull.NormalizePullArgs("", "", "", arch).arch;
        List<StoredTag> tags = ReadTagRecords();
        var names = new Dictionary<string, List<string>>(StringComparer.Ordinal);
        var pinned = new HashSet<string>(StringComparer.Ordinal);
        var legacy = new HashSet<string>(StringComparer.Ordinal);
        foreach (StoredTag t in tags)
        {
            if (!t.Rec.Named)
            {
                legacy.Add(t.Rec.Digest);
                continue;
            }
            if (t.Rec.Architecture != arch)
            {
                continue;
            }
            string key = Image.ImageKey(t.Rec.BaseURL, t.Rec.Repository, t.Rec.Digest);
            if (t.Rec.Tag == t.Rec.Digest)
            {
                pinned.Add(key);
            }
            else
            {
                if (!names.TryGetValue(key, out List<string>? l))
                {
                    l = [];
                    names[key] = l;
                }
                l.Add(t.Rec.Tag);
            }
        }
        var images = new List<Image>();
        foreach (string name in ListDir())
        {
            if (!name.StartsWith(ImagePrefix, StringComparison.Ordinal) || !name.EndsWith(CacheJSONSuffix, StringComparison.Ordinal))
            {
                continue;
            }
            ImageRecord rec;
            DecodedRecord dec;
            try
            {
                (rec, dec) = DecodeRecord(FileOps.ReadFileShared(Path.Join(_dir, name)), "", arch);
            }
            catch (Exception e) when (e is IOException or OciException)
            {
                continue;
            }
            Image img = NewImage(rec, dec);
            img.Tags = names.TryGetValue(img.Key, out List<string>? tl) ? [.. tl] : [];
            img.Tags.Sort(StringComparer.Ordinal);
            img.Pinned = pinned.Contains(img.Key);
            img.LegacyTagged = legacy.Contains(img.Digest);
            images.Add(img);
        }
        // slices.SortFunc is not stable, but the comparison is total unless two
        // records share created time, name, ID, and digest, which differ in key.
        images.Sort((a, b) =>
        {
            int c = Pull.CompareTime(b.Created, a.Created);
            if (c != 0)
            {
                return c;
            }
            c = string.CompareOrdinal(a.Name, b.Name);
            if (c != 0)
            {
                return c;
            }
            c = string.CompareOrdinal(a.ID, b.ID);
            return c != 0 ? c : string.CompareOrdinal(a.Digest, b.Digest);
        });
        return images;
    }

    private Image NewImage(ImageRecord rec, DecodedRecord dec)
    {
        var img = new Image
        {
            BaseURL = rec.BaseURL,
            Repository = rec.Repository,
            Architecture = rec.Architecture,
            Digest = rec.Digest,
            ID = dec.Manifest.Config.Digest,
            Config = dec.Cfg,
            Source = rec.Source,
            Record = rec,
        };
        try
        {
            (ImageConfigFile cfg, _) = Pull.ParseImageConfigFile(dec.Config, "", -1);
            img.OS = cfg.OS;
            if (cfg.DiffIDs is not null)
            {
                foreach (string d in cfg.DiffIDs)
                {
                    (img.DiffIDs ??= []).Add(d);
                }
            }
            if (cfg.Created is GoTime created)
            {
                img.Created = created;
            }
        }
        catch (OciException)
        {
        }
        foreach (string hex in dec.LayerHex)
        {
            img.LayerDigests.Add("sha256:" + hex);
            if (FileOps.StatPath(Path.Join(_dir, hex + LayerSuffix())) is { } st)
            {
                img.Size += st.Size;
            }
        }
        return img;
    }

    /// <summary>
    /// Select finds the images that query names: a reference, an image ID, an
    /// ID prefix of at least four hex digits, or a manifest digest.
    /// </summary>
    public Selection Select(string query, string arch)
    {
        arch = Pull.NormalizePullArgs("", "", "", arch).arch;
        List<Image> images = ListImages(arch);
        Reference r;
        bool parsed;
        try
        {
            r = Reference.Parse(query);
            parsed = true;
        }
        catch (OciException)
        {
            r = default;
            parsed = false;
        }
        if (parsed)
        {
            Image? img = ImageByReference(images, r, arch);
            if (img is not null)
            {
                return new Selection([img], r);
            }
        }
        return SelectByID(images, query);
    }

    private Image? ImageByReference(List<Image> images, Reference r, string arch)
    {
        string digest = r.Digest;
        if (digest == "")
        {
            try
            {
                digest = ResolveTagDigest(r.BaseURL(), r.Repository, r.Tag, arch);
            }
            catch (OciException e) when (OciErrors.Is(e, OciErrors.ErrNotCached))
            {
                return null;
            }
        }
        string want = Image.ImageKey(r.BaseURL(), r.Repository, digest);
        return images.FirstOrDefault(i => i.Key == want);
    }

    private static bool IsLowerHex(string s) => s.All(c => c is (>= '0' and <= '9') or (>= 'a' and <= 'f'));

    private static Selection SelectByID(List<Image> images, string query)
    {
        string q = query.Trim(Reference.GoSpace).ToLowerInvariant();
        if (q.StartsWith("sha256:", StringComparison.Ordinal))
        {
            q = q[7..];
        }
        if (q.Length < MinIDPrefix || q.Length > 64 || !IsLowerHex(q))
        {
            throw OciErrors.Wrap($"oci: image is not in the layer cache: {query}", OciErrors.ErrNotCached);
        }
        var matches = new List<Image>();
        var ids = new HashSet<string>(StringComparer.Ordinal);
        foreach (Image img in images)
        {
            string id = img.ID.StartsWith("sha256:", StringComparison.Ordinal) ? img.ID[7..] : img.ID;
            if (id.StartsWith(q, StringComparison.Ordinal))
            {
                matches.Add(img);
                ids.Add(img.ID);
            }
        }
        if (q.Length == 64 && matches.Count == 0)
        {
            matches.AddRange(images.Where(img => img.Digest == "sha256:" + q));
        }
        if (matches.Count == 0)
        {
            throw OciErrors.Wrap($"oci: image is not in the layer cache: {query}", OciErrors.ErrNotCached);
        }
        if (ids.Count > 1)
        {
            throw OciErrors.Wrap($"oci: the image ID prefix matches several images: {query}", OciErrors.ErrAmbiguousImage);
        }
        return new Selection(matches, null);
    }

    /// <summary>Tag gives img another name. The target must carry a tag and no digest.</summary>
    public void Tag(Image img, Reference target)
    {
        if (target.Tag == "" || target.Digest != "")
        {
            throw new OciException($"oci: tag target {target.Familiar()} must have a tag and no digest");
        }
        string baseURL = target.BaseURL();
        if (Image.ImageKey(baseURL, target.Repository, img.Digest) != img.Key)
        {
            CopyRecord(img, baseURL, target.Repository);
        }
        StoreTag(baseURL, target.Repository, target.Tag, img.Architecture, img.Digest);
    }

    private void CopyRecord(Image img, string baseURL, string repository)
    {
        string p = ImageRecordPath(baseURL, repository, img.Digest, img.Architecture);
        try
        {
            DecodeRecord(FileOps.ReadFileShared(p), img.Digest, img.Architecture);
            return;
        }
        catch (Exception e) when (e is IOException or OciException)
        {
        }
        ImageRecord rec = img.Record.Clone();
        if (rec.Source != SourceArchive && rec.OriginRepository == "" && img.Named)
        {
            rec.OriginBaseURL = img.BaseURL;
            rec.OriginRepository = img.Repository;
        }
        rec.BaseURL = baseURL;
        rec.Repository = repository;
        FileOps.WriteFileAtomic(Path.GetDirectoryName(p)!, Path.GetFileName(p), rec.Marshal());
    }

    /// <summary>Untag removes one tag of img and deletes the image when nothing else names it.</summary>
    public RemoveReport Untag(Image img, string tag)
    {
        var report = new RemoveReport();
        RemoveTagRecord(img, tag, report);
        if (StillReferenced(img))
        {
            return report;
        }
        DropRecord(img, report);
        return report;
    }

    /// <summary>Remove deletes every name of img, its record, and unused layers.</summary>
    public RemoveReport Remove(Image img)
    {
        var report = new RemoveReport();
        RemoveInto(img, report);
        return report;
    }

    private void RemoveInto(Image img, RemoveReport report)
    {
        foreach (string tag in img.Tags)
        {
            RemoveTagRecord(img, tag, report);
        }
        if (img.Pinned)
        {
            RemoveTagRecord(img, img.Digest, report);
        }
        DropRecord(img, report);
    }

    private void RemoveTagRecord(Image img, string tag, RemoveReport report)
    {
        try
        {
            FileOps.Remove(TagRecordPath(img.BaseURL, img.Repository, tag, img.Architecture));
        }
        catch (OciPathException e) when (e.NotExist)
        {
            throw OciErrors.Wrap($"oci: image is not in the layer cache: {img.ReferenceOf(tag).Familiar()}", OciErrors.ErrNotCached);
        }
        catch (IOException e)
        {
            throw new OciException("oci: remove tag record: " + e.Message, e);
        }
        if (img.Named)
        {
            report.Untagged.Add(img.ReferenceOf(tag).Familiar());
        }
    }

    private bool StillReferenced(Image img)
    {
        foreach (StoredTag t in ReadTagRecords())
        {
            if (!t.Rec.Named)
            {
                if (t.Rec.Digest == img.Digest)
                {
                    return true;
                }
                continue;
            }
            if (t.Rec.Architecture == img.Architecture && Image.ImageKey(t.Rec.BaseURL, t.Rec.Repository, t.Rec.Digest) == img.Key)
            {
                return true;
            }
        }
        return false;
    }

    private void DropRecord(Image img, RemoveReport report)
    {
        try
        {
            FileOps.Remove(ImageRecordPath(img.BaseURL, img.Repository, img.Digest, img.Architecture));
        }
        catch (OciPathException e) when (e.NotExist)
        {
        }
        catch (IOException e)
        {
            throw new OciException("oci: remove image record: " + e.Message, e);
        }
        List<Image> remaining = ListImages(img.Architecture);
        if (!remaining.Any(o => o.ID == img.ID))
        {
            if (img.Named && !img.FromArchive)
            {
                string digestRef = img.ReferenceOf(img.Digest).Familiar();
                if (!report.Untagged.Contains(digestRef))
                {
                    report.Untagged.Add(digestRef);
                }
            }
            report.Deleted.Add(img.ID);
        }
        Exception? err = OciErrors.Join([RemoveUnusedLayers(img.LayerDigests), RemoveUnusedBlobs(img.LayerDigests)]);
        if (err is not null)
        {
            throw err;
        }
    }

    private HashSet<string> UsedLayers()
    {
        var used = new HashSet<string>(StringComparer.Ordinal);
        foreach (string name in ListDir())
        {
            if (!name.StartsWith(ImagePrefix, StringComparison.Ordinal) || !name.EndsWith(CacheJSONSuffix, StringComparison.Ordinal))
            {
                continue;
            }
            try
            {
                (_, DecodedRecord dec) = DecodeRecord(FileOps.ReadFileShared(Path.Join(_dir, name)), "", "");
                used.UnionWith(dec.LayerHex);
            }
            catch (Exception e) when (e is IOException or OciException)
            {
            }
        }
        return used;
    }

    private Exception? RemoveUnusedLayers(List<string> candidates)
    {
        HashSet<string> used;
        try
        {
            used = UsedLayers();
        }
        catch (OciException e)
        {
            return e;
        }
        var errs = new List<Exception?>();
        foreach (string digest in candidates)
        {
            string hex = NormalizeDigestHex(digest);
            if (hex == "" || used.Contains(hex))
            {
                continue;
            }
            ForgetVerified(hex);
            foreach (string p in (string[])[Path.Join(_dir, hex + LayerSuffix()), SumPath(hex), IdPath(hex)])
            {
                errs.Add(RemoveIgnoringMissing(p, "oci: remove unused layer file: "));
            }
        }
        return OciErrors.Join(errs);
    }

    /// <summary>CachedDigest: the manifest digest the cache holds for a reference, and whether its record verifies.</summary>
    public bool CachedDigest(string baseURL, string repository, string reference, string arch, out string digest)
    {
        digest = "";
        (baseURL, repository, reference, arch) = Pull.NormalizePullArgs(baseURL, repository, reference, arch);
        try
        {
            string d = ResolveTagDigest(baseURL, repository, reference, arch);
            DecodeRecord(FileOps.ReadFileShared(ImageRecordPath(baseURL, repository, d, arch)), d, arch);
            digest = d;
            return true;
        }
        catch (Exception e) when (e is IOException or OciException)
        {
            return false;
        }
    }

    // ------------------------------------------------------------------ prune

    /// <summary>PruneImages deletes dangling (or all) images and sweeps orphaned files.</summary>
    public PruneReport PruneImages(PruneOptions opts)
    {
        long beforeBytes = CacheFileBytes();
        List<Image> images = ListImages(opts.Arch);
        var report = new PruneReport();
        var errs = new List<Exception?>();
        foreach (Image img in images)
        {
            if (!opts.All && img.Referenced)
            {
                continue;
            }
            var rep = new RemoveReport();
            Exception? err = null;
            try
            {
                RemoveInto(img, rep);
            }
            catch (OciException e)
            {
                err = e;
            }
            foreach (string u in rep.Untagged)
            {
                if (!report.Untagged.Contains(u))
                {
                    report.Untagged.Add(u);
                }
            }
            foreach (string d in rep.Deleted)
            {
                if (!report.Deleted.Contains(d))
                {
                    report.Deleted.Add(d);
                }
            }
            if (err is not null && !OciErrors.Is(err, OciErrors.ErrNotCached))
            {
                errs.Add(err);
            }
        }
        errs.Add(SweepOrphanedCacheFiles());
        try
        {
            long after = CacheFileBytes();
            if (beforeBytes > after)
            {
                report.SpaceReclaimed = beforeBytes - after;
            }
        }
        catch (OciException)
        {
        }
        Exception? joined = OciErrors.Join(errs);
        if (joined is not null)
        {
            throw new PruneException(report, joined);
        }
        return report;
    }

    private Exception? SweepOrphanedCacheFiles()
    {
        var errs = new List<Exception?>();
        List<StoredTag> tags;
        try
        {
            tags = ReadTagRecords();
        }
        catch (OciException e)
        {
            return e;
        }
        foreach (StoredTag t in tags)
        {
            if (!t.Rec.Named)
            {
                continue;
            }
            string imgRec = ImageRecordPath(t.Rec.BaseURL, t.Rec.Repository, t.Rec.Digest, t.Rec.Architecture);
            if (FileOps.StatPath(imgRec) is null)
            {
                errs.Add(RemoveIgnoringMissing(t.Path, "oci: remove orphaned tag record: "));
            }
        }
        HashSet<string> used;
        List<string> names;
        try
        {
            used = UsedLayers();
            names = ListDir();
        }
        catch (OciException e)
        {
            errs.Add(e);
            return OciErrors.Join(errs);
        }
        string layerSuffix = LayerSuffix(), sumSuffix = SumSuffix(), idSuffix = IdSuffix();
        foreach (string name in names)
        {
            string full = Path.Join(_dir, name);
            if (Directory.Exists(full))
            {
                continue;
            }
            if (name.EndsWith(sumSuffix, StringComparison.Ordinal))
            {
                if (!used.Contains(name[..^sumSuffix.Length]))
                {
                    errs.Add(RemoveIgnoringMissing(full, "oci: remove orphaned layer sum: "));
                }
            }
            else if (name.EndsWith(idSuffix, StringComparison.Ordinal))
            {
                string hex = name[..^idSuffix.Length];
                if (!used.Contains(hex) || !File.Exists(Path.Join(_dir, hex + layerSuffix)))
                {
                    errs.Add(RemoveIgnoringMissing(full, "oci: remove orphaned layer identity record: "));
                }
            }
            else if (name.EndsWith(layerSuffix, StringComparison.Ordinal))
            {
                string hex = name[..^layerSuffix.Length];
                if (!used.Contains(hex))
                {
                    ForgetVerified(hex);
                    errs.Add(RemoveIgnoringMissing(full, "oci: remove orphaned layer image: "));
                }
            }
        }
        errs.Add(SweepOrphanedBlobs());
        return OciErrors.Join(errs);
    }

    private bool IsOwnedCacheFile(string name) =>
        (name.StartsWith(ImagePrefix, StringComparison.Ordinal) && name.EndsWith(CacheJSONSuffix, StringComparison.Ordinal)) ||
        (name.StartsWith(TagPrefix, StringComparison.Ordinal) && name.EndsWith(CacheJSONSuffix, StringComparison.Ordinal)) ||
        name.EndsWith(LayerSuffix(), StringComparison.Ordinal) || name.EndsWith(SumSuffix(), StringComparison.Ordinal) || name.EndsWith(IdSuffix(), StringComparison.Ordinal);

    private long CacheFileBytes()
    {
        if (!Directory.Exists(_dir))
        {
            return 0;
        }
        long total = 0;
        foreach (string name in ListDir())
        {
            if (!IsOwnedCacheFile(name))
            {
                continue;
            }
            if (FileOps.StatPath(Path.Join(_dir, name)) is { IsRegular: true } st)
            {
                total += st.Size;
            }
        }
        return total + BlobCacheBytes();
    }

    /// <summary>DiskUsage: total and reclaimable usage across amd64 and arm64 records.</summary>
    public CacheDiskUsage DiskUsage()
    {
        var seenIDs = new HashSet<string>(StringComparer.Ordinal);
        var activeIDs = new HashSet<string>(StringComparer.Ordinal);
        var activeLayers = new HashSet<string>(StringComparer.Ordinal);
        var activeRecordFiles = new HashSet<string>(StringComparer.Ordinal);
        foreach (string arch in (string[])["amd64", "arm64"])
        {
            foreach (Image img in ListImages(arch))
            {
                seenIDs.Add(img.ID);
                if (!img.Referenced)
                {
                    continue;
                }
                activeIDs.Add(img.ID);
                activeRecordFiles.Add(Path.GetFileName(ImageRecordPath(img.BaseURL, img.Repository, img.Digest, img.Architecture)));
                foreach (string d in img.LayerDigests)
                {
                    string hex = NormalizeDigestHex(d);
                    if (hex != "")
                    {
                        activeLayers.Add(hex);
                    }
                }
            }
        }
        foreach (StoredTag t in ReadTagRecords())
        {
            if (!t.Rec.Named)
            {
                activeRecordFiles.Add(Path.GetFileName(t.Path));
                continue;
            }
            if (FileOps.StatPath(ImageRecordPath(t.Rec.BaseURL, t.Rec.Repository, t.Rec.Digest, t.Rec.Architecture)) is not null)
            {
                activeRecordFiles.Add(Path.GetFileName(t.Path));
            }
        }
        if (!Directory.Exists(_dir))
        {
            return default;
        }
        string layerSuffix = LayerSuffix(), sumSuffix = SumSuffix(), idSuffix = IdSuffix();
        long total = 0, reclaimable = 0;
        foreach (string name in ListDir())
        {
            if (!IsOwnedCacheFile(name))
            {
                continue;
            }
            if (FileOps.StatPath(Path.Join(_dir, name)) is not { IsRegular: true } st)
            {
                continue;
            }
            long sz = st.Size;
            total += sz;
            if (name.EndsWith(sumSuffix, StringComparison.Ordinal))
            {
                if (!activeLayers.Contains(name[..^sumSuffix.Length]))
                {
                    reclaimable += sz;
                }
            }
            else if (name.EndsWith(idSuffix, StringComparison.Ordinal))
            {
                string hex = name[..^idSuffix.Length];
                if (!activeLayers.Contains(hex) || !File.Exists(Path.Join(_dir, hex + layerSuffix)))
                {
                    reclaimable += sz;
                }
            }
            else if (name.EndsWith(layerSuffix, StringComparison.Ordinal))
            {
                if (!activeLayers.Contains(name[..^layerSuffix.Length]))
                {
                    reclaimable += sz;
                }
            }
            else if (!activeRecordFiles.Contains(name))
            {
                reclaimable += sz;
            }
        }
        (long blobTotal, long blobReclaimable) = BlobDiskUsage(ActiveBlobDigests(activeLayers));
        return new CacheDiskUsage(seenIDs.Count, activeIDs.Count, total + blobTotal, reclaimable + blobReclaimable);
    }
}

/// <summary>A PruneImages failure that still carries the partial report.</summary>
public sealed class PruneException(PruneReport report, Exception err) : OciException(err.Message, err)
{
    public PruneReport Report { get; } = report;
}
